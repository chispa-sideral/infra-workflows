import unittest

from infra_workflow.contracts import Rejected, classify_plan


class PreviewTests(unittest.TestCase):
    def test_import_and_move_only_are_state_changes(self):
        base = dict(format_version="1.2", errored=False, planned_values={}, configuration={})
        for extra in [
            {"change": {"actions": ["no-op"], "importing": {"id": "existing"}}},
            {"change": {"actions": ["no-op"]}, "previous_address": "old"},
        ]:
            plan = base | {"resource_changes": [extra]}
            self.assertEqual(classify_plan(2, plan), "changes")
            with self.assertRaises(Rejected):
                classify_plan(0, plan)

    def test_incomplete_is_never_noop(self):
        base = dict(format_version="1.2", errored=False, planned_values={}, configuration={})
        self.assertEqual(classify_plan(0, base), "no_changes")
        changed = base | dict(resource_changes=[dict(change=dict(actions=["create"]))])
        self.assertEqual(classify_plan(2, changed), "changes")
        for code, plan in [
            (1, base),
            (0, {}),
            (0, changed),
            (2, base),
            (0, base | dict(deferred_changes=[{}])),
            (0, base | dict(errored=True)),
        ]:
            with self.subTest(code=code, plan=plan), self.assertRaises(Rejected):
                classify_plan(code, plan)
