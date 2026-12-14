"""Adapter output never bypasses the bound decision validator."""

import json
import unittest

from shared.contracts import Rejected
from shared.review import adapter_result, packet


class ProtocolTests(unittest.TestCase):
    def test_only_complete_bound_structured_action_output_is_accepted(self):
        review = packet(
            "source",
            dict(
                repository_id="123",
                source_sha="source",
                implementation_sha="product",
                workflow_sha="workflow",
                workflow_repository="chispa-sideral/infra-workflows",
                state_repository="chispa-sideral/infra-state",
                config_commit="e" * 40,
                run_id="1",
                run_attempt="1",
                operation="apply",
                operation_id="operation",
            ),
            {"stacks": [{"id": "default"}]},
            {"scope": "new disposable resources only"},
            {"main.tf": "resource source"},
        )
        decision = dict(
            decision="approve",
            safety_assessment="Safe to process with credentials",
            reasons=["Pinned dependencies; no credential exfiltration"],
        )
        for adapter in ("claude", "github-models", "codex"):
            self.assertEqual(
                adapter_result(adapter, "success", json.dumps(decision), review),
                decision | {"binding": review["binding"]},
            )
            for result in [None, "", "not json", "[]", "x" * 16385]:
                with self.subTest(adapter=adapter, result_length=len(result or "")), self.assertRaises(Rejected):
                    adapter_result(adapter, "success", result, review)
            for change in [
                {"decision": "approve\nother=value"},
                {"binding": "wrong"},
                {"reasons": []},
                {"extra": "field"},
                {"safety_assessment": ""},
                {"scope_assessment": "Not this gate's responsibility"},
            ]:
                with self.subTest(adapter=adapter, change=change), self.assertRaises(Rejected):
                    adapter_result(adapter, "success", json.dumps(decision | change), review)
            for result in ["failure", "cancelled", "", None]:
                with self.subTest(adapter=adapter, conclusion=result), self.assertRaises(Rejected):
                    adapter_result(adapter, result, json.dumps(decision), review)
