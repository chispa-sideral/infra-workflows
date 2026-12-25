"""PR results remain useful on failures without publishing private plans/state."""

import copy
import json
from pathlib import Path
import tempfile
from typing import Any
import unittest
from unittest.mock import Mock

from infra_workflow.contracts import Rejected
from jobs.report.scripts.report import collect, decision_rows, publish, render


class ReportingTests(unittest.TestCase):
    def test_attempts_survive_failure_and_no_change_summaries(self):
        for record in [
            {"failure": "no reviewer available"},
            {"reviewer": "codex/astra:medium", "decision": {"decision": "approve"}},
        ]:
            record = {**record, "attempts": ["claude/sonnet:medium (rate limited)"]}
            lines = decision_rows("effects-decision", "Effects", record, True)
            self.assertIn("rate limited", " ".join(lines))
            self.assertIn(record.get("reviewer", "no reviewer available"), " ".join(lines))

    def setUp(self):
        self.env = {
            "GITHUB_REPOSITORY": "owner/consumer",
            "GITHUB_REPOSITORY_ID": "123",
            "GITHUB_RUN_ID": "7",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_EVENT_NAME": "pull_request",
            "INFRA_SOURCE_SHA": "a" * 40,
        }
        self.stages: dict[str, Any] = {
            key: {"result": "success", "outputs": {}} for key in ["trust-gate", "plans-preview", "scope-gate", "apply"]
        }
        for key in ["trust-gate", "scope-gate"]:
            self.stages[key]["outputs"]["decision"] = "approve"
        self.records: dict[str, Any] = {
            "review": {
                "source_sha": "a" * 40,
                "plan_sha256": "private-plan-digest",
                "stacks": [
                    {
                        "id": "default",
                        "preview": {
                            "status": "changes",
                            "effects": {
                                "resources": [
                                    {
                                        "address": "google_storage_bucket.example",
                                        "actions": ["create"],
                                        "before": "not for publication",
                                    }
                                ]
                            },
                        },
                    }
                ],
            },
            "effects-decision": {
                "decision": {
                    "decision": "approve",
                    "scope_assessment": "Covered",
                    "effects_assessment": "Private bucket",
                    "reasons": ["A disposable resource"],
                }
            },
        }

    def test_pr_reports_plan_and_reason_without_claiming_apply_or_exposing_plan_values(self):
        self.stages["apply"]["result"] = "skipped"
        body, passed = render(self.env, self.stages, self.records)
        self.assertTrue(passed)
        for expected in [
            "google\\_storage\\_bucket.example",
            "create",
            "Private bucket",
            "PRs cannot apply",
            "fresh preview",
            "actions/runs/7",
        ]:
            self.assertIn(expected, body)
        for private in ["not for publication", "private-plan-digest"]:
            self.assertNotIn(private, body)

    def test_several_stacks_are_told_apart_and_one_never_reached_is_not_reported_as_applied(self):
        (entry,) = self.records["review"]["stacks"]
        self.records["review"]["stacks"] = [entry | {"id": "net"}, entry | {"id": "app"}]
        self.records["apply-receipt"] = {
            "status": "failed",
            "state_setup": {"status": "succeeded", "blobs": {"net": "", "app": ""}},
            "stacks": [
                {"id": "net", "apply": "unknown", "readback": "succeeded", "resources": ["owned"]},
                {"id": "app", "apply": "not_run", "readback": "not_run", "resources": []},
            ],
        }
        body, _ = render(self.env | {"GITHUB_EVENT_NAME": "push"}, self.stages, self.records)
        for expected in [
            "net: google\\_storage\\_bucket.example | create",
            "app: google\\_storage\\_bucket.example | create",
            "- net: apply unknown, readback succeeded; 1 managed resources remain.",
            "- app: not applied.",
        ]:
            self.assertIn(expected, body)

    def test_a_stack_without_state_reports_what_its_run_did(self):
        results = [{"address": "dc: One", "actions": [action]} for action in ("update", "no-op", "failed")]
        self.records["apply-receipt"] = {
            "status": "failed",
            "state_setup": {"status": "succeeded", "blobs": {"net": ""}},
            "stacks": [
                {"id": "net", "apply": "succeeded", "readback": "succeeded", "resources": []},
                {"id": "ad", "apply": "unknown", "readback": "succeeded", "resources": results},
                {"id": "same", "apply": "succeeded", "readback": "succeeded", "resources": results[:2]},
                {"id": "late", "apply": "unknown", "readback": "failed", "resources": []},
            ],
        }
        body, _ = render(self.env | {"GITHUB_EVENT_NAME": "push"}, self.stages, self.records)
        for expected in [
            "- net: apply succeeded, readback succeeded; 0 managed resources remain.",
            "- ad: apply unknown, readback succeeded; 1 of 3 task results are changes, 1 failed with unknown effect.",
            "- same: apply succeeded, readback succeeded; 1 of 2 task results are changes.",
            "- late: apply unknown, readback failed; what it changed is unknown.",
        ]:
            self.assertIn(expected, body)

    def test_import_and_move_are_reported_even_with_no_provider_actions(self):
        preview = self.records["review"]["stacks"][0]["preview"]
        preview["effects"]["resources"] = [
            {"address": "resource.adopted", "actions": ["no-op"], "importing": {"id": {"redacted": True}}},
            {"address": "resource.moved", "actions": ["no-op"], "previous_address": "resource.old"},
        ]
        body, _ = render(self.env, self.stages, self.records)
        self.assertIn("import (adopt existing resource)", body)
        self.assertIn("move from resource.old", body)
        self.assertNotIn("**No infrastructure changes.**", body)

    def test_trust_gate_reports_only_execution_safety(self):
        self.records["source-decision"] = {
            "decision": {
                "decision": "approve",
                "safety_assessment": "No credential exfiltration or gate bypass found.",
                "reasons": ["Detailed source evidence retained in receipt"],
            }
        }
        body, passed = render(self.env, self.stages, self.records)
        self.assertTrue(passed)
        section = body.split("### Trust gate · approve")[1].split("### Scope gate")[0]
        self.assertIn("**Execution safety:** No credential exfiltration or gate bypass found.", section)
        self.assertNotIn("**Scope:**", section)
        self.assertNotIn("**Effects:**", section)
        self.assertNotIn("Detailed source evidence", section)
        self.records["source-decision"]["decision"].update(
            decision="reject", reasons=["Untrusted hook reads credentials"]
        )
        self.stages["trust-gate"]["outputs"]["decision"] = "reject"
        body, passed = render(self.env, self.stages, self.records)
        self.assertFalse(passed)
        self.assertIn("- Untrusted hook reads credentials", body)

    def test_complete_approved_no_change_review_is_one_line(self):
        preview = self.records["review"]["stacks"][0]["preview"]
        preview.update(status="no_changes", effects={"resources": []})
        self.records["effects-decision"]["decision"]["reasons"] = ["Verbose unchanged-resource inventory " * 100]
        body, passed = render(self.env, self.stages, self.records)
        self.assertTrue(passed)
        section = body.split("### Scope gate · approve\n\n")[1].split("\n\n")[0]
        self.assertEqual(section, "**No infrastructure changes.**")
        for redundant in ["Proposed infrastructure", "No resource changes | no-op", "Verbose", "**Scope:**"]:
            self.assertNotIn(redundant, body)

    def test_noop_never_hides_refusals_drift_or_preview_limitations(self):
        preview = self.records["review"]["stacks"][0]["preview"]
        preview.update(status="no_changes", effects={"resources": []})
        for caveat in [
            {"status": "incomplete"},
            {"drift_observed": True},
            {"limitations": ["Unknown provider effects"]},
            {"effects": {"resources": [{"address": "resource", "actions": ["delete"]}]}},
        ]:
            records = copy.deepcopy(self.records)
            records["review"]["stacks"][0]["preview"].update(caveat)
            body, _ = render(self.env, self.stages, records)
            self.assertNotIn("**No infrastructure changes.**", body)
            self.assertIn("**Scope:** Covered", body)
        for decision in ["reject", "escalate"]:
            self.records["effects-decision"]["decision"].update(decision=decision, reasons=["Requires attention"])
            self.stages["scope-gate"]["outputs"]["decision"] = decision
            body, passed = render(self.env, self.stages, self.records)
            self.assertFalse(passed)
            self.assertNotIn("**No infrastructure changes.**", body)
            self.assertIn("- Requires attention", body)

    def test_reject_failure_and_acknowledged_effects_remain_distinct(self):
        for result in ["failure", "cancelled", "skipped"]:
            stages = copy.deepcopy(self.stages)
            stages["scope-gate"]["result"] = result
            self.assertFalse(render(self.env, stages, {})[1])
        for decision in ["reject", "escalate", ""]:
            stages = copy.deepcopy(self.stages)
            stages["scope-gate"]["outputs"]["decision"] = decision
            self.assertFalse(render(self.env, stages, {})[1])
        actual = {
            "status": "failed",
            "verification": {"status": "failed"},
            "state_setup": {"status": "succeeded", "blobs": {"default": ""}},
            "stacks": [{"id": "default", "apply": "succeeded", "readback": "succeeded", "resources": ["owned"]}],
        }
        stages = copy.deepcopy(self.stages)
        stages["apply"]["result"] = "failure"
        body, passed = render(
            self.env | {"GITHUB_EVENT_NAME": "push"}, stages, self.records | {"apply-receipt": actual}
        )
        self.assertFalse(passed)
        self.assertIn("apply succeeded, readback succeeded", body)
        self.assertIn("verification: **failed**", body)

    def test_model_text_is_bounded_and_cannot_mention_people_or_inject_html(self):
        record = copy.deepcopy(self.records)
        record["effects-decision"]["decision"]["reasons"] = ["<script> @owner [fake](https://example)\n" + "x" * 9000]
        body, _ = render(self.env, self.stages, record)
        self.assertNotIn("<script>", body)
        self.assertNotIn("@owner", body)
        self.assertNotIn("[fake]", body)
        self.assertLess(len(body), 4000)

    def test_collection_reads_each_downloaded_artifact_and_gate_failures(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            self.assertEqual(collect(root), {})
            for kind, name, value in [
                ("review", "review.json", self.records["review"]),
                ("effects-decision", "decision.json", self.records["effects-decision"]),
                ("source-decision", "failure.json", {"failure": "model unavailable"}),
                ("apply-receipt", "unrelated.json", {"status": "ignored"}),
            ]:
                (root / kind).mkdir()
                (root / kind / name).write_text(json.dumps(value))
            self.assertEqual(
                collect(root),
                {
                    "review": self.records["review"],
                    "effects-decision": self.records["effects-decision"],
                    "source-decision": {"failure": "model unavailable"},
                },
            )
            (root / "review" / "review.json").write_bytes(b" " * 2097153)
            with self.assertRaises(Rejected):
                collect(root)

    def test_one_bot_comment_updates_and_stale_pr_run_cannot_overwrite_new_source(self):
        with tempfile.TemporaryDirectory() as area:
            path = Path(area) / "event.json"
            path.write_text(json.dumps({"number": 12}))
            env = self.env | {"GITHUB_EVENT_PATH": str(path)}
            client = Mock()
            client.get.return_value = {"state": "open", "head": {"sha": "a" * 40, "repo": {"id": 123}}}
            marker = "<!-- infra-workflows:123:12 -->"
            client.pages.return_value = [
                {"id": 98, "user": {"login": "human"}, "body": marker},
                {"id": 99, "user": {"login": "github-actions[bot]"}, "body": marker},
            ]
            self.assertEqual(publish(client, env, "results"), [12])
            client.write.assert_called_once_with(
                "repos/owner/consumer/issues/comments/99", marker + "\nresults", "PATCH"
            )
            client.reset_mock()
            client.get.return_value = {"state": "open", "head": {"sha": "b" * 40, "repo": {"id": 123}}}
            self.assertEqual(publish(client, env, "stale results"), [])
            client.write.assert_not_called()

    def test_main_only_updates_prs_merged_as_this_exact_commit(self):
        client = Mock()
        client.pages.side_effect = [
            [
                {"number": 12, "merged_at": "now", "merge_commit_sha": "a" * 40},
                {"number": 13, "merged_at": "now", "merge_commit_sha": "b" * 40},
            ],
            [],
        ]
        self.assertEqual(publish(client, self.env | {"GITHUB_EVENT_NAME": "push"}, "deployed"), [12])
        self.assertIn("issues/12/comments", client.write.call_args.args[0])

    def test_deployment_report_layout_truncation_and_failures(self):
        changes: list[dict[str, Any]] = [{"address": f"r.n{index}", "actions": ["create"]} for index in range(41)]
        changes[0] |= {"importing": {"id": {"redacted": True}}}
        changes[1] |= {"previous_address": "r.old"}
        records = {
            "review": {
                "stacks": [
                    {
                        "id": "default",
                        "preview": {
                            "status": "changes",
                            "effects": {"resources": changes},
                            "drift_observed": True,
                            "limitations": ["x"],
                        },
                    }
                ]
            },
            "source-decision": {"failure": "model unavailable"},
            "effects-decision": {
                "decision": {
                    "decision": "approve",
                    "scope_assessment": "S",
                    "effects_assessment": "E",
                    "reasons": ["r1"],
                }
            },
            "apply-receipt": {"status": "succeeded", "verification": {"status": "passed"}, "stacks": []},
        }
        body, passed = render(self.env | {"GITHUB_EVENT_NAME": "push"}, self.stages, records)
        rows = [
            "r.n0 | import (adopt existing resource), create",
            "r.n1 | move from r.old, create",
            *[f"r.n{index} | create" for index in range(2, 40)],
        ]
        self.assertTrue(passed)
        self.assertEqual(
            body,
            "\n".join(
                [
                    "## Infrastructure deployment",
                    "",
                    "Source `aaaaaaaaaaaa` · [Run and receipts](https://github.com/owner/consumer/actions/runs/7)",
                    "",
                    "Stage | Result | Decision",
                    "--- | --- | ---",
                    "Trust gate | success | approve",
                    "Infrastructure preview | success | —",
                    "Scope gate | success | approve",
                    "Apply | success | —",
                    "",
                    "### Proposed infrastructure",
                    "",
                    "Resource | Action",
                    "--- | ---",
                    *rows,
                    "… | 1 more in the plan review",
                    "",
                    "**Provider drift observed.** See the plan review.",
                    "",
                    "**Preview limitations.** See the plan review.",
                    "",
                    "**Trust gate failed:** model unavailable",
                    "",
                    "### Scope gate · approve",
                    "",
                    "**Scope:** S",
                    "",
                    "**Effects:** E",
                    "",
                    "- r1",
                    "",
                    "### Actual result",
                    "",
                    "Apply operation: **succeeded**. Consuming verification: **passed**.",
                    "",
                ]
            ),
        )
