"""Protect decision binding across source, scope, preview and saved-plan substitution."""

import copy
import json
import unittest

from infra_workflow.contracts import Rejected, encoded, sha256
from infra_workflow.review import adapter_result, effects_packet, packet, prompt, review_document, validate

IDENTITY = dict(
    repository_id="123",
    source_sha="a" * 40,
    implementation_sha="implementation",
    run_id="1",
    run_attempt="1",
    workflow_sha="workflow",
    workflow_repository="chispa-sideral/infra-workflows",
    state_repository="chispa-sideral/infra-state",
    config_commit="e" * 40,
    operation="apply",
    operation_id="operation",
)
PLAN, REVIEW = "b" * 64, "9" * 64


def source():
    return packet(
        "source", IDENTITY, {"stacks": [{"id": "default"}]}, {"scope": "approved"}, {"infra/main.tf": "reviewed source"}
    )


def review(status="changes"):
    return {
        "source_sha": "a" * 40,
        "state_commit": "f" * 40,
        "state_blobs": {"default": "d" * 40},
        "stacks": [
            {
                "id": "default",
                "preview": {
                    "status": status,
                    "plan_sha256": PLAN,
                    "effects": {"resources": [{"address": "r.x", "actions": ["create"]}]},
                    "limitations": [],
                    "drift_observed": False,
                },
            }
        ],
    }


class ReviewTests(unittest.TestCase):
    def test_decision_cannot_authorize_changed_inputs_or_skip_review(self):
        reviewed = packet(
            "effects",
            IDENTITY,
            {"stacks": [{"id": "whoami"}]},
            {"resource_types": ["cloudflare_record"]},
            {"main.tf": "reviewed source"},
            dict(
                status="changes",
                review_sha256="review",
                effects={"resources": [dict(address="cloudflare_record.owned", actions=["create"])]},
            ),
        )
        approval = dict(
            decision="approve",
            binding=reviewed["binding"],
            scope_assessment="Within approved scope",
            effects_assessment="Source and checks satisfy required behavior",
            reasons=["Only project-owned effects"],
        )
        validate(approval, reviewed)
        for field, value in [
            ("identity", IDENTITY | {"source_sha": "substituted"}),
            ("approved_scope", {"resource_types": ["anything"]}),
            ("specification", {"stacks": [{"id": "substituted"}]}),
            ("sources", {"main.tf": "substituted"}),
            ("preview", reviewed["preview"] | {"review_sha256": "substituted"}),
            ("identity", IDENTITY | {"operation": "preview"}),
            ("identity", IDENTITY | {"run_attempt": "2"}),
            ("identity", IDENTITY | {"workflow_sha": "substituted"}),
            ("identity", IDENTITY | {"config_commit": "0" * 40}),
            ("identity", IDENTITY | {"state_repository": "other/state"}),
        ]:
            changed = copy.deepcopy(reviewed)
            changed[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Rejected, "reviewed inputs"):
                validate(approval, changed)

    def test_effects_packet_binds_the_review_digest_the_source_and_every_stacks_plan(self):
        reviewed = effects_packet(source(), review(), REVIEW)
        self.assertEqual((reviewed["phase"], reviewed["preview"]["review_sha256"]), ("effects", REVIEW))
        self.assertEqual(reviewed["preview"]["state_blobs"], {"default": "d" * 40})
        self.assertEqual(
            reviewed["preview"]["effects"]["default"]["resources"], [{"address": "r.x", "actions": ["create"]}]
        )
        self.assertNotEqual(reviewed["binding"], effects_packet(source(), review(), "c" * 64)["binding"])
        (entry,) = review()["stacks"]
        for changed in [
            review() | {"source_sha": "d" * 40},
            review() | {"stacks": []},
            review() | {"stacks": [entry, entry]},
            review() | {"stacks": [entry | {"id": "other"}]},
            review() | {"stacks": [entry | {"preview": entry["preview"] | {"plan_sha256": "not-a-digest"}}]},
            review()
            | {"stacks": [entry | {"preview": {k: v for k, v in entry["preview"].items() if k != "plan_sha256"}}]},
            review() | {"state_blobs": {"undeclared": "d" * 40}},
            review() | {"state_blobs": {"default": "short"}},
            review() | {"extra": True},
            review("incomplete"),
        ]:
            with self.subTest(changed=changed), self.assertRaises(Rejected):
                effects_packet(source(), changed, REVIEW)

    def test_an_empty_journal_is_explained_for_odoo_stacks_alone_and_excuses_no_incomplete_preview(self):
        stacks = [{"id": "default", "adapter": "odoo", "path": "infra/erp"}]
        prepared = packet("source", IDENTITY, {"stacks": stacks}, {"scope": "approved"}, {"infra/erp/main.ts": "x"})
        unchanged = review("no_changes") | {"state_blobs": {"default": ""}}
        unchanged["stacks"][0]["preview"]["effects"] = {"resources": []}
        reviewed = effects_packet(prepared, unchanged, REVIEW)
        # What the prompt refers to is in the packet.
        self.assertEqual(reviewed["specification"]["stacks"][0]["adapter"], "odoo")
        self.assertEqual(reviewed["preview"]["status"], "no_changes")
        self.assertEqual(reviewed["preview"]["state_blobs"], {"default": ""})
        text = " ".join(prompt("effects").split())
        for sentence in (
            "For a stack whose adapter in specification.stacks is odoo, that blob is only stateman's recovery journal",
            "In a complete preview, an empty blob and no effects on records are therefore expected",
            "It excuses nothing else: judge drift, limitations, other contradictions and every effect as usual, "
            "and the state of other adapters as before.",
            "An incomplete or failed preview cannot become approval or no_changes.",
        ):
            with self.subTest(sentence=sentence):
                self.assertIn(sentence, text)
        for status in ("incomplete", "failed"):
            unchanged["stacks"][0]["preview"]["status"] = status
            with self.subTest(status=status), self.assertRaisesRegex(Rejected, "incomplete preview"):
                effects_packet(prepared, unchanged, REVIEW)

    def test_review_document_is_accepted_only_with_the_planner_digest(self):
        data = encoded(review())
        self.assertEqual(review_document(data, sha256(data)), review())
        changed = encoded(
            review()
            | {
                "stacks": [
                    {"id": "default", "preview": review()["stacks"][0]["preview"] | {"effects": {"resources": []}}}
                ]
            }
        )
        for document, digest in [
            (changed, sha256(data)),
            (data, sha256(changed)),
            (data, ""),
            (data, None),
            (data, sha256(data).upper()),
            (b" " * 1048577, sha256(b" " * 1048577)),
        ]:
            with self.subTest(digest=digest), self.assertRaises(Rejected):
                review_document(document, digest)

    def test_incomplete_preview_cannot_be_approved_even_by_valid_ai_result(self):
        reviewed = packet(
            "effects",
            IDENTITY,
            {"stacks": [{"id": "default"}]},
            {"scope": "approved"},
            {"main.tf": "source"},
            dict(status="incomplete", review_sha256="review", effects={"resources": []}),
        )
        with self.assertRaisesRegex(Rejected, "incomplete"):
            validate(
                dict(
                    decision="approve",
                    binding=reviewed["binding"],
                    scope_assessment="yes",
                    effects_assessment="yes",
                    reasons=["unsupported claim"],
                ),
                reviewed,
            )

    def test_effect_reviewer_result_must_carry_exactly_the_effects_fields(self):
        reviewed = effects_packet(source(), review("no_changes"), REVIEW)
        result = dict(
            decision="approve", scope_assessment="Covered", effects_assessment="No changes", reasons=["No effects"]
        )
        for adapter in ("claude", "codex"):
            self.assertEqual(
                adapter_result(adapter, "success", json.dumps(result), reviewed),
                result | {"binding": reviewed["binding"]},
            )
            with self.assertRaises(Rejected):
                adapter_result(adapter, "failure", json.dumps(result), reviewed)
        for changed in [
            result | {"safety_assessment": "extra"},
            {k: v for k, v in result.items() if k != "effects_assessment"},
        ]:
            with self.assertRaises(Rejected):
                adapter_result("claude", "success", json.dumps(changed), reviewed)


if __name__ == "__main__":
    unittest.main()
