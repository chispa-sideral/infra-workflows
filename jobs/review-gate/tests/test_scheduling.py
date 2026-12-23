"""Evaluate the actual workflow's gate predicates against refusal combinations.

This covers the workflow contract locally; hosted example refusals separately
establish GitHub's actual scheduling and credential boundaries.
"""

import copy
from itertools import product
from pathlib import Path
import re
from typing import Any
import unittest

import yaml

from shared.contracts import UniqueLoader


class SchedulingTests(unittest.TestCase):
    def test_one_root_per_repository_no_toolset_and_no_environment_input(self):
        root = Path(__file__).resolve().parents[3]
        workflow = yaml.load((root / ".github/workflows/infra.yml").read_text(), Loader=UniqueLoader)
        self.assertFalse((root / ".github/workflows/common-review.yml").exists())
        self.assertEqual(
            set(workflow["on"]["workflow_call"]["inputs"]),
            {"paths", "state-commit", "project-age-recipient", "runs-on", "tailscale", "tailscale-exit-node"},
        )
        self.assertEqual(workflow["on"]["workflow_call"]["inputs"]["runs-on"]["default"], '["ubuntu-24.04"]')
        self.assertEqual(set(workflow["on"]["workflow_call"]["secrets"]), {"bootstrap", "project-inputs"})
        recipient = workflow["on"]["workflow_call"]["inputs"]["project-age-recipient"]
        self.assertEqual(recipient["default"], "")
        self.assertFalse(recipient.get("required", False))
        for job in ("plans-preview", "apply"):
            self.assertEqual(
                self.jobs[job]["env"]["INFRA_PROJECT_AGE_RECIPIENT"], "${{ inputs.project-age-recipient }}"
            )
        self.assertNotIn("INFRA_ENVIRONMENT", workflow["env"])
        self.assertNotIn("INFRA_TOOLSET", workflow["env"])
        # Pull requests and the admitted branch queue apart; neither cancels the other.
        self.assertEqual(
            workflow["concurrency"],
            {
                "group": "infra-${{ github.repository_id }}-${{ github.event_name == 'pull_request'"
                " && 'preview' || 'main' }}",
                "cancel-in-progress": False,
                "queue": "max",
            },
        )

    def setUp(self):
        path = Path(__file__).resolve().parents[3] / ".github/workflows/infra.yml"
        self.jobs = yaml.load(path.read_text(), Loader=UniqueLoader)["jobs"]
        self.needs: dict[str, Any] = {
            "trust-gate": {"result": "success", "outputs": {"decision": "approve"}},
            "plans-preview": {"result": "success", "outputs": {"artifact_id": "123"}},
            "scope-gate": {"result": "success", "outputs": {"decision": "approve"}},
        }

    def scheduled(self, name, needs, event="push"):
        job = self.jobs[name]
        dependencies = job["needs"]
        if isinstance(dependencies, str):
            dependencies = [dependencies]
        if any(needs[stage]["result"] != "success" for stage in dependencies):
            return False  # Job conditions have an implicit success() guard.

        def value(match):
            stage, output, field = match.groups()
            context = needs[stage]["outputs"] if output else needs[stage]
            return repr(context.get(field, ""))

        expression = re.sub(r"needs\.([a-z-]+)\.(outputs\.)?([a-z_]+)", value, job["if"])
        expression = expression.replace("github.event_name", repr(event)).replace("&&", " and ").replace("||", " or ")
        return bool(eval(expression, {"__builtins__": {}}, {}))

    def test_source_refusal_never_schedules_preview(self):
        self.assertTrue(self.scheduled("plans-preview", self.needs))
        for decision in ["reject", "escalate", "", "APPROVE"]:
            changed = copy.deepcopy(self.needs)
            changed["trust-gate"]["outputs"] = {"decision": decision}
            with self.subTest(decision=decision):
                self.assertFalse(self.scheduled("plans-preview", changed))

    def test_maintained_jobs_use_configurable_runner_bounded_time_and_provenance(self):
        root = Path(__file__).resolve().parents[3]
        expected_runs_on = "${{ fromJSON(inputs.runs-on) }}"
        for job, minutes in [("trust-gate", 20), ("plans-preview", 30), ("scope-gate", 20), ("apply", 45)]:
            self.assertEqual(self.jobs[job]["runs-on"], expected_runs_on)
            self.assertEqual(self.jobs[job]["timeout-minutes"], minutes)
        for job, phase in [("plans-preview", "planner"), ("apply", "executor")]:
            self.assertEqual(self.jobs[job]["environment"], "machines-" + phase)
        for gate in ("trust-gate", "scope-gate"):
            self.assertNotIn("models", self.jobs[gate]["permissions"])
            step = next(s for s in self.jobs[gate]["steps"] if s.get("id") == "gate")
            self.assertEqual(step["env"]["INFRA_WORKFLOW_REF"], "${{ job.workflow_ref }}")
            self.assertEqual(step["env"]["INFRA_IMPLEMENTATION_SHA"], "${{ job.workflow_sha }}")
        for job, step_id, access in [("plans-preview", "preview", "read"), ("apply", "apply", "write")]:
            login = next(s for s in self.jobs[job]["steps"] if s.get("id") == "github-provider")
            self.assertEqual(login["with"]["access"], access)
            self.assertEqual(login["with"]["allow-provider"], "true")
            op = next(s for s in self.jobs[job]["steps"] if s.get("id") == step_id)
            self.assertEqual(op["env"]["INFRA_WORKFLOW_REF"], "${{ job.workflow_ref }}")
            self.assertEqual(op["env"]["INFRA_IMPLEMENTATION_SHA"], "${{ job.workflow_sha }}")
            self.assertEqual(
                self.jobs[job]["env"]["INFRA_CONFIG_COMMIT"], "${{ needs.trust-gate.outputs.config_commit }}"
            )
        app = yaml.load((root / "jobs/github-provider/action.yml").read_text(), Loader=UniqueLoader)
        state_login = next(step for step in app["runs"]["steps"] if step.get("id") == "state")
        self.assertEqual(state_login["with"]["repositories"], "${{ steps.app.outputs.repo }}")
        self.assertEqual(state_login["with"]["permission-contents"], "${{ inputs.access }}")
        provider_prep = next(step for step in app["runs"]["steps"] if step.get("id") == "provider")
        self.assertEqual(provider_prep["env"]["INFRA_PROVIDER_ACCESS"], "${{ inputs.access }}")
        provider_login = next(step for step in app["runs"]["steps"] if step.get("id") == "login")
        self.assertEqual(
            {k: v for k, v in provider_login["with"].items() if k.startswith("permission-")},
            {
                "permission-secrets": "${{ inputs.access }}",
                "permission-environments": "${{ inputs.access }}",
                "permission-administration": "${{ inputs.access }}",
                "permission-pages": "${{ steps.provider.outputs.permission-pages }}",
            },
        )
        self.assertNotIn("issue", self.jobs)
        # Report holds no custody and stays on a hosted runner.
        self.assertEqual(self.jobs["report"]["runs-on"], "ubuntu-24.04")

    def tailscale_expression(self, expression, join, exit_node, configured):
        """Evaluate a workflow boolean expression for one choice of Tailscale inputs and tenant setting."""
        values = {
            "inputs.tailscale": join,
            "inputs.tailscale-exit-node": exit_node,
            "needs.trust-gate.outputs.has_tailscale": configured,
        }
        expression = re.sub(r"(?:inputs|needs)\.[\w.-]+", lambda name: repr(values[name[0]]), expression)
        expression = re.sub(r"!(?!=)", " not ", expression).replace("&&", " and ").replace("||", " or ")
        return eval(expression, {"__builtins__": {}}, {})

    def test_conflicting_tailscale_inputs_fail_before_any_other_trust_gate_step(self):
        reject = self.jobs["trust-gate"]["steps"][0]
        self.assertNotIn("uses", reject)
        self.assertNotIn("continue-on-error", reject)
        self.assertEqual(reject["run"].splitlines()[-1], "exit 1")
        for join, exit_node in product([True, False], repeat=2):
            with self.subTest(join=join, exit_node=exit_node):
                self.assertIs(self.tailscale_expression(reject["if"], join, exit_node, "true"), exit_node and not join)

    def test_tailscale_only_runs_for_configured_operations_or_explicit_exit_request(self):
        root = Path(__file__).resolve().parents[3]
        workflow = yaml.load((root / ".github/workflows/infra.yml").read_text(), Loader=UniqueLoader)
        for name, default in [("tailscale", True), ("tailscale-exit-node", False)]:
            option = workflow["on"]["workflow_call"]["inputs"][name]
            self.assertEqual(option["type"], "boolean")
            self.assertIs(option["default"], default)
        for job, spec in self.jobs.items():
            operation = job in {"plans-preview", "apply"}
            for step in spec["steps"]:
                if step.get("uses") == "$/jobs/github-provider":
                    inputs = step["with"]
                    if operation:
                        self.assertEqual(spec["permissions"]["id-token"], "write")
                        self.assertEqual(inputs["tailscale-exit-node"], "${{ inputs.tailscale-exit-node }}")
                        # Without the delimiters GitHub would pass the expression as literal text.
                        self.assertRegex(inputs["prepare-tailscale"], r"^\$\{\{ .+ \}\}$")
                        expression = inputs["prepare-tailscale"][3:-2].strip()
                        for join, exit_node, configured in product([True, False], [True, False], ["true", "false", ""]):
                            with self.subTest(job=job, join=join, exit_node=exit_node, configured=configured):
                                self.assertIs(
                                    self.tailscale_expression(expression, join, exit_node, configured),
                                    join and (configured != "false" or exit_node),
                                )
                    else:
                        self.assertNotIn("prepare-tailscale", inputs)
                self.assertFalse(step.get("uses", "").startswith("tailscale/"))
        login = yaml.load((root / "jobs/github-provider/action.yml").read_text(), Loader=UniqueLoader)
        self.assertEqual(login["inputs"]["prepare-tailscale"]["default"], "false")
        prepare = next(step for step in login["runs"]["steps"] if step.get("id") == "tailscale")
        self.assertEqual(prepare["if"], "inputs.prepare-tailscale == 'true'")
        join = next(step for step in login["runs"]["steps"] if step.get("uses", "").startswith("tailscale/"))
        self.assertEqual(join["if"], "steps.tailscale.outputs.oauth-client-id != ''")
        self.assertEqual(
            join["with"],
            {
                key: "${{ steps.tailscale.outputs." + key + " }}"
                for key in ["oauth-client-id", "audience", "tags", "args"]
            },
        )

    def test_consumer_state_login_requests_contents_read_on_configured_state_repository(self):
        root = Path(__file__).resolve().parents[3]
        action = yaml.load((root / ".github/actions/read-state/action.yml").read_text(), Loader=UniqueLoader)
        steps = {step.get("id"): step for step in action["runs"]["steps"]}
        self.assertEqual(
            steps["login"]["with"],
            {
                "client-id": "${{ inputs.app-client-id }}",
                "private-key": "${{ inputs.app-private-key }}",
                "owner": "${{ steps.target.outputs.owner }}",
                "repositories": "${{ steps.target.outputs.repo }}",
                "permission-contents": "read",
            },
        )
        self.assertEqual(steps["state"]["env"]["INFRA_STATE_REPOSITORY"], "${{ steps.target.outputs.repository }}")
        self.assertEqual(steps["state"]["env"]["INFRA_STATE_READ_TOKEN"], "${{ steps.login.outputs.token }}")

    def test_failure_diagnostics_observe_all_job_results_with_read_only_permissions(self):
        job = self.jobs["failure-diagnostics"]
        self.assertEqual(set(job["needs"]), self.jobs.keys() - {"failure-diagnostics"})
        self.assertEqual(job["if"], "always() && contains(needs.*.result, 'failure')")
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertEqual(job["runs-on"], self.jobs["plans-preview"]["runs-on"])
        login, step = job["steps"]
        self.assertEqual(login["uses"], "$/jobs/github-provider")
        self.assertEqual(login["with"]["access"], "read")
        self.assertEqual(step["uses"], "$/jobs/failure-diagnostics")
        self.assertTrue(step["continue-on-error"])
        self.assertEqual(
            set(step["env"]),
            {
                "GH_TOKEN",
                "INFRA_BOOTSTRAP",
                "INFRA_STATE_TOKEN",
                "INFRA_TRUST_RESULT",
                "INFRA_PREVIEW_RESULT",
                "INFRA_SCOPE_RESULT",
                "INFRA_APPLY_RESULT",
                "INFRA_REPORT_RESULT",
                "INFRA_PREVIEW_FAILURE",
                "INFRA_APPLY_FAILURE",
                "INFRA_PREVIEW_FAILURE_DETAIL",
                "INFRA_APPLY_FAILURE_DETAIL",
            },
        )
        self.assertEqual(step["env"]["GH_TOKEN"], "")

    def test_failed_stage_cannot_reuse_outputs_to_schedule_dependents(self):
        for name in ["plans-preview", "scope-gate", "apply"]:
            dependencies = self.jobs[name]["needs"]
            for stage in [dependencies] if isinstance(dependencies, str) else dependencies:
                for result in ["failure", "cancelled", "skipped"]:
                    changed = copy.deepcopy(self.needs)
                    changed[stage]["result"] = result
                    with self.subTest(job=name, stage=stage, result=result):
                        self.assertFalse(self.scheduled(name, changed))

    def test_effect_refusal_missing_preview_or_pr_cannot_schedule_apply(self):
        self.assertTrue(self.scheduled("apply", self.needs))
        self.assertFalse(self.scheduled("apply", self.needs, "pull_request"))
        for decision in ["reject", "escalate", "", "APPROVE"]:
            changed = copy.deepcopy(self.needs)
            changed["scope-gate"]["outputs"]["decision"] = decision
            self.assertFalse(self.scheduled("apply", changed))
        changed = copy.deepcopy(self.needs)
        changed["plans-preview"]["outputs"] = {}
        self.assertFalse(self.scheduled("scope-gate", changed))
