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

from infra_workflow.contracts import UniqueLoader


class SchedulingTests(unittest.TestCase):
    def test_one_root_per_repository_no_toolset_and_no_environment_input(self):
        root = Path(__file__).resolve().parents[5]
        workflow = yaml.load((root / ".github/workflows/infra.yml").read_text(), Loader=UniqueLoader)
        self.assertFalse((root / ".github/workflows/common-review.yml").exists())
        self.assertEqual(
            set(workflow["on"]["workflow_call"]["inputs"]),
            {"paths", "state-commit", "project-age-recipient", "runs-on", "tailscale", "tailscale-exit-node", "broker"},
        )
        self.assertTrue(workflow["on"]["workflow_call"]["inputs"]["broker"]["required"])
        self.assertEqual(workflow["on"]["workflow_call"]["inputs"]["runs-on"]["default"], '["ubuntu-24.04"]')
        # No caller-supplied bootstrap credential: the broker derives the tenant from the job's identity.
        self.assertEqual(set(workflow["on"]["workflow_call"]["secrets"]), {"project-inputs"})
        self.assertNotIn("secrets.bootstrap", (root / ".github/workflows/infra.yml").read_text())
        recipient = workflow["on"]["workflow_call"]["inputs"]["project-age-recipient"]
        self.assertEqual(recipient["default"], "")
        self.assertFalse(recipient.get("required", False))
        for job in ("plans-preview", "apply"):
            self.assertEqual(
                self.jobs[job]["env"]["INFRA_PROJECT_AGE_RECIPIENT"], "${{ inputs.project-age-recipient }}"
            )
        self.assertNotIn("INFRA_ENVIRONMENT", workflow["env"])
        self.assertNotIn("INFRA_TOOLSET", workflow["env"])

    def setUp(self):
        path = Path(__file__).resolve().parents[5] / ".github/workflows/infra.yml"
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

    def event_expression(self, expression, event, *, number=None, cancelled=False, outputs=None, results=()):
        """Evaluate a workflow expression on the triggering event, cancellation and earlier jobs' results."""
        expression = re.sub(
            r"needs\.([a-z-]+)\.outputs\.([a-z_]+)",
            lambda match: repr((outputs or {}).get(match[1], {}).get(match[2], "")),
            expression,
        ).replace("needs.*.result", repr(list(results)))
        for name, value in {
            "github.event.pull_request.number": number,
            "github.repository_id": "123",
            "github.event_name": event,
        }.items():
            expression = expression.replace(name, repr(value))
        expression = re.sub(r"!(?!=)", " not ", expression).replace("&&", " and ").replace("||", " or ")
        functions = {
            "format": str.format,
            "cancelled": lambda: cancelled,
            "always": lambda: True,
            "contains": lambda values, value: value in values,
        }
        return eval(expression.strip(), {"__builtins__": {}}, functions)

    def concurrency(self, event, number=None):
        path = Path(__file__).resolve().parents[5] / ".github/workflows/infra.yml"
        settings = yaml.load(path.read_text(), Loader=UniqueLoader)["concurrency"]
        self.assertEqual(set(settings), {"group", "cancel-in-progress", "queue"})
        group = re.sub(
            r"\$\{\{(.+?)\}\}",
            lambda match: str(self.event_expression(match[1], event, number=number)),
            settings["group"],
        )
        for key in ("cancel-in-progress", "queue"):
            self.assertRegex(settings[key], r"^\$\{\{ .+ \}\}$")
        cancel = self.event_expression(settings["cancel-in-progress"][3:-2], event, number=number)
        queue = self.event_expression(settings["queue"][3:-2], event, number=number)
        return group, cancel, queue

    def test_new_preview_cancels_only_the_same_pull_request(self):
        # `queue: max` with `cancel-in-progress: true` is a workflow validation error on GitHub.
        self.assertEqual(self.concurrency("pull_request", 7), ("infra-123-preview-7", True, "single"))
        self.assertEqual(self.concurrency("pull_request", 8), ("infra-123-preview-8", True, "single"))

    def test_runs_that_can_apply_share_one_queue_and_are_never_cancelled(self):
        for event in ["push", "workflow_dispatch", "schedule"]:
            with self.subTest(event=event):
                self.assertTrue(self.scheduled("apply", self.needs, event))
                self.assertEqual(self.concurrency(event), ("infra-123-main", False, "max"))
        # The runs that can be cancelled never contain an apply.
        self.assertFalse(self.scheduled("apply", self.needs, "pull_request"))

    def test_only_a_cancelled_preview_goes_unreported(self):
        for event, cancelled in product(["pull_request", "push", "workflow_dispatch", "schedule"], [True, False]):
            with self.subTest(event=event, cancelled=cancelled):
                self.assertIs(
                    self.event_expression(self.jobs["report"]["if"], event, cancelled=cancelled),
                    not (event == "pull_request" and cancelled),
                )

    def test_a_superseded_preview_is_neither_reported_nor_diagnosed(self):
        stages = ["trust-gate", "plans-preview", "scope-gate"]
        for stage, superseded in product(stages, [True, False]):
            # The stage that finds the moved head fails like any refused stage; only its output differs.
            outputs = {stage: {"superseded": "true"}} if superseded else {}
            with self.subTest(stage=stage, superseded=superseded):
                for job in ["report", "failure-diagnostics"]:
                    self.assertIs(
                        self.event_expression(
                            self.jobs[job]["if"], "pull_request", outputs=outputs, results=["failure"]
                        ),
                        not superseded,
                    )
        for stage in stages:
            step = "preview" if stage == "plans-preview" else "gate"
            self.assertEqual(self.jobs[stage]["outputs"]["superseded"], "${{ steps." + step + ".outputs.superseded }}")
        jobs = Path(__file__).resolve().parents[2]
        for name, step in [("review-gate", "prepare"), ("plans-preview", "operation")]:
            action = yaml.load((jobs / name / "action.yml").read_text(), Loader=UniqueLoader)
            self.assertEqual(action["outputs"]["superseded"]["value"], "${{ steps." + step + ".outputs.superseded }}")

    def test_source_refusal_never_schedules_preview(self):
        self.assertTrue(self.scheduled("plans-preview", self.needs))
        for decision in ["reject", "escalate", "", "APPROVE"]:
            changed = copy.deepcopy(self.needs)
            changed["trust-gate"]["outputs"] = {"decision": decision}
            with self.subTest(decision=decision):
                self.assertFalse(self.scheduled("plans-preview", changed))

    def test_maintained_jobs_use_configurable_runner_bounded_time_and_provenance(self):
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
        for job, step_id in [("plans-preview", "preview"), ("apply", "apply")]:
            login = next(s for s in self.jobs[job]["steps"] if s.get("id") == "github-provider")
            self.assertEqual(login["with"]["allow-provider"], "true")
            op = next(s for s in self.jobs[job]["steps"] if s.get("id") == step_id)
            self.assertEqual(op["env"]["INFRA_WORKFLOW_REF"], "${{ job.workflow_ref }}")
            self.assertEqual(op["env"]["INFRA_IMPLEMENTATION_SHA"], "${{ job.workflow_sha }}")
            self.assertEqual(op["env"]["INFRA_GITHUB_PROVIDER_TOKEN"], "${{ steps.github-provider.outputs.token }}")
            self.assertEqual(
                self.jobs[job]["env"]["INFRA_CONFIG_COMMIT"], "${{ needs.trust-gate.outputs.config_commit }}"
            )
        self.assertNotIn("issue", self.jobs)
        # Every job follows the caller's runner selector, so a caller without GitHub-hosted runners
        # can finish a run. Report still holds no brokered custody: no OIDC permission, no bootstrap.
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                self.assertEqual(job["runs-on"], expected_runs_on)
        self.assertEqual(
            self.jobs["report"]["permissions"], {"contents": "read", "actions": "read", "pull-requests": "write"}
        )

    def tailscale_expression(self, expression, join, exit_node):
        """Evaluate a workflow boolean expression for one choice of Tailscale inputs."""
        values = {"inputs.tailscale": join, "inputs.tailscale-exit-node": exit_node}
        expression = re.sub(r"inputs\.[\w-]+", lambda name: repr(values[name[0]]), expression)
        return eval(expression.replace("&&", " and ").replace("||", " or "), {"__builtins__": {}}, {})

    def test_tailscale_only_runs_for_operations_that_request_it(self):
        root = Path(__file__).resolve().parents[5]
        workflow = yaml.load((root / ".github/workflows/infra.yml").read_text(), Loader=UniqueLoader)
        for name in ["tailscale", "tailscale-exit-node"]:
            option = workflow["on"]["workflow_call"]["inputs"][name]
            self.assertEqual(option["type"], "boolean")
            self.assertIs(option["default"], False)
        joining = {"trust-gate", "plans-preview", "scope-gate", "apply"}
        for job, spec in self.jobs.items():
            for step in spec["steps"]:
                self.assertFalse(step.get("uses", "").startswith("tailscale/"))
                if step.get("id") != "github-provider":
                    self.assertNotIn("inputs.tailscale", str(step))
            login = next((step.get("with", {}) for step in spec["steps"] if step.get("id") == "github-provider"), {})
            if job not in joining:
                self.assertEqual(login, {})
                continue
            self.assertEqual(spec["permissions"]["id-token"], "write")
            # Without the delimiters GitHub would pass the expression as literal text.
            self.assertRegex(login["prepare-tailscale"], r"^\$\{\{ .+ \}\}$")
            expression = login["prepare-tailscale"][3:-2].strip()
            for join, exit_node in product([True, False], repeat=2):
                with self.subTest(job=job, join=join, exit_node=exit_node):
                    self.assertIs(self.tailscale_expression(expression, join, exit_node), join or exit_node)
            # Only the trust gate, which chooses the config pin, may join without one.
            self.assertEqual(login.get("require-config-pin", "true"), "false" if job == "trust-gate" else "true")
        for job in ("plans-preview", "apply"):
            login = next(step for step in self.jobs[job]["steps"] if step.get("id") == "github-provider")
            self.assertEqual(login["with"]["tailscale-exit-node"], "${{ inputs.tailscale-exit-node }}")
        for job in ("trust-gate", "scope-gate"):
            # An environment would make a gate match trust rules meant for the planner or executor.
            self.assertNotIn("environment", self.jobs[job])
            ids = [step.get("id") for step in self.jobs[job]["steps"]]
            self.assertLess(ids.index("github-provider"), ids.index("gate"))
            login = self.jobs[job]["steps"][ids.index("github-provider")]
            self.assertNotIn("tailscale-exit-node", login["with"])
        self.assertEqual(
            self.jobs["scope-gate"]["env"]["INFRA_CONFIG_COMMIT"], "${{ needs.trust-gate.outputs.config_commit }}"
        )
        login = yaml.load(
            (root / "components/workflow/jobs/github-provider/action.yml").read_text(), Loader=UniqueLoader
        )
        for name, default in [
            ("prepare-tailscale", "false"),
            ("tailscale-exit-node", "false"),
            ("require-config-pin", "true"),
        ]:
            self.assertEqual(login["inputs"][name]["default"], default)
        prepare = next(step for step in login["runs"]["steps"] if step.get("id") == "tailscale")
        self.assertEqual(prepare["if"], "inputs.prepare-tailscale == 'true'")
        self.assertEqual(prepare["env"]["INFRA_REQUIRE_CONFIG_PIN"], "${{ inputs.require-config-pin }}")
        join = next(step for step in login["runs"]["steps"] if step.get("uses", "").startswith("tailscale/"))
        self.assertEqual(join["if"], "steps.tailscale.outputs.oauth-client-id != ''")
        self.assertEqual(join["env"], {"GH_TOKEN": ""})
        self.assertEqual(
            join["with"],
            {
                key: "${{ steps.tailscale.outputs." + key + " }}"
                for key in ["oauth-client-id", "audience", "tags", "args"]
            }
            # Restored binaries would run as root unverified, and a consumer's branch can write the cache.
            | {"use-cache": "false"},
        )

    def test_every_custody_job_bootstraps_once_at_the_broker_and_revokes_its_tokens(self):
        root = Path(__file__).resolve().parents[5]
        brokered = self.jobs.keys() - {"report"}
        self.assertNotIn("id-token", self.jobs["report"]["permissions"])
        self.assertFalse(any("github-provider" in str(step) for step in self.jobs["report"]["steps"]))
        for name in brokered:
            job = self.jobs[name]
            with self.subTest(job=name):
                self.assertEqual(job["permissions"]["id-token"], "write")
                logins = [s for s in job["steps"] if s.get("id") == "github-provider"]
                self.assertEqual(len(logins), 1)
                self.assertEqual(
                    logins[0]["env"],
                    {"INFRA_BROKER": "${{ inputs.broker }}", "INFRA_WORKFLOW_REF": "${{ job.workflow_ref }}"},
                )
                self.assertNotIn("access", logins[0].get("with", {}))
                # Brokered values reach a step only through that step's own `env`.
                for step in job["steps"]:
                    for variable, value in step.get("env", {}).items():
                        if variable == "INFRA_BOOTSTRAP":
                            self.assertEqual(value, "${{ steps.github-provider.outputs.bootstrap }}")
                        if variable == "INFRA_STATE_TOKEN":
                            self.assertEqual(value, "${{ steps.github-provider.outputs.state-token }}")
                revoke = job["steps"][-1]
                self.assertEqual(
                    (revoke["uses"], revoke["if"]), ("$/components/workflow/jobs/github-provider", "always()")
                )
                # Only the jobs that may hold a stack's login ask the broker again, to end what it issued.
                operation = name in {"plans-preview", "apply"}
                self.assertEqual(revoke["with"], {"revoke": "true"} | ({"allow-provider": "true"} if operation else {}))
                self.assertTrue(revoke["continue-on-error"])
                self.assertEqual(revoke["env"]["INFRA_STATE_TOKEN"], "${{ steps.github-provider.outputs.state-token }}")
                location = {name: revoke["env"].get(name) for name in logins[0]["env"]}
                self.assertEqual(location, logins[0]["env"] if operation else dict.fromkeys(location))
                # Of the other steps only `apply` asks the broker for anything: the runtime keys.
                askers = [s["id"] for s in job["steps"] if "INFRA_BROKER" in s.get("env", {}) and "id" in s]
                self.assertEqual(askers, ["github-provider", *(["apply"] if name == "apply" else [])])
                holders = [s for s in job["steps"] if "INFRA_ISSUED" in s.get("env", {})]
                self.assertEqual([s["id"] for s in holders], [name.removeprefix("plans-")] if operation else [])
                for step in holders:
                    self.assertEqual(step["env"]["INFRA_ISSUED"], "${{ steps.github-provider.outputs.issued }}")
        action = yaml.load(
            (root / "components/workflow/jobs/github-provider/action.yml").read_text(), Loader=UniqueLoader
        )
        steps = action["runs"]["steps"]
        self.assertFalse(any("create-github-app-token" in step.get("uses", "") for step in steps))
        bootstrap = next(step for step in steps if step.get("id") == "bootstrap")
        self.assertEqual(bootstrap["if"], "inputs.revoke != 'true'")
        self.assertTrue(bootstrap["run"].endswith('prepare.py" bootstrap'))
        self.assertTrue(steps[-1]["run"].endswith('prepare.py" revoke'))
        self.assertEqual(steps[-1]["if"], "always() && inputs.revoke == 'true'")
        # Revocation runs with what the bootstrap step installed and never repeats the setup.
        self.assertEqual(steps[0]["if"], "inputs.revoke != 'true'")
        for path in [
            "components/workflow/jobs/github-provider/action.yml",
            ".github/actions/read-state/action.yml",
            ".github/workflows/infra.yml",
        ]:
            self.assertNotIn("GITHUB_ENV", (root / path).read_text())

    def test_reviewers_never_run_as_javascript_actions(self):
        root = Path(__file__).resolve().parents[5]
        gate = yaml.load((root / "components/workflow/jobs/review-gate/action.yml").read_text(), Loader=UniqueLoader)
        used = [step["uses"].split("@")[0] for step in gate["runs"]["steps"] if "uses" in step]
        self.assertEqual(
            used,
            ["astral-sh/setup-uv", "actions/download-artifact", "actions/setup-node", "actions/upload-artifact"],
        )
        self.assertEqual([step["id"] for step in gate["runs"]["steps"] if "run" in step], ["prepare", "decision"])

    def test_consumer_state_read_asks_the_broker_for_a_read_token(self):
        root = Path(__file__).resolve().parents[5]
        action = yaml.load((root / ".github/actions/read-state/action.yml").read_text(), Loader=UniqueLoader)
        self.assertEqual(set(action["inputs"]), {"broker", "age-key", "commit", "stack"})
        self.assertFalse(action["inputs"]["age-key"].get("required", False))
        self.assertTrue(action["inputs"]["broker"]["required"])
        setup, state = action["runs"]["steps"]
        self.assertTrue(setup["uses"].startswith("astral-sh/setup-uv@"))
        self.assertEqual(
            state["env"],
            {
                "INFRA_BROKER": "${{ inputs.broker }}",
                "INFRA_PROJECT_AGE_KEY": "${{ inputs.age-key }}",
                "INFRA_STATE_COMMIT": "${{ inputs.commit }}",
                "INFRA_STACK": "${{ inputs.stack }}",
            },
        )

    def test_apply_takes_the_review_digest_the_scope_gate_approved(self):
        self.assertEqual(self.jobs["scope-gate"]["outputs"]["review_sha256"], "${{ steps.gate.outputs.review_sha256 }}")
        self.assertEqual(
            self.jobs["apply"]["env"]["INFRA_REVIEW_SHA256"], "${{ needs.scope-gate.outputs.review_sha256 }}"
        )

    def test_operations_install_tools_and_ask_for_logins_by_the_stacks_the_trust_gate_verified(self):
        self.assertEqual(self.jobs["trust-gate"]["outputs"]["stacks"], "${{ steps.gate.outputs.stacks }}")
        jobs = Path(__file__).resolve().parents[2]
        for name in ("plans-preview", "apply"):
            with self.subTest(job=name):
                self.assertEqual(self.jobs[name]["env"]["INFRA_STACKS"], "${{ needs.trust-gate.outputs.stacks }}")
                # Each phase has logins of its own.
                logins = name.removeprefix("plans-") + "_logins"
                self.assertEqual(self.jobs["trust-gate"]["outputs"][logins], f"${{{{ steps.gate.outputs.{logins} }}}}")
                self.assertEqual(
                    self.jobs[name]["env"]["INFRA_LOGINS"], f"${{{{ needs.trust-gate.outputs.{logins} }}}}"
                )
                action = yaml.load((jobs / name / "action.yml").read_text(), Loader=UniqueLoader)
                tofu = next(step for step in action["runs"]["steps"] if step.get("id") == "tofu")
                self.assertEqual(tofu["if"], "contains(fromJSON(env.INFRA_STACKS).*.adapter, 'opentofu')")
                node = next(step for step in action["runs"]["steps"] if step.get("id") == "node")
                self.assertEqual(node["if"], "contains(fromJSON(env.INFRA_STACKS).*.adapter, 'odoo')")
                # A third party's action, in a job that holds credentials: it receives none of them.
                handed = next(s for s in self.jobs[name]["steps"] if s["uses"].endswith("/jobs/" + name))["env"]
                held = {key for key, value in handed.items() if "steps." in value or "secrets." in value}
                self.assertEqual(node["env"], dict.fromkeys(held | {"GH_TOKEN"}, ""))
                collections = next(step for step in action["runs"]["steps"] if step.get("id") == "collections")
                declared = "contains(fromJSON(env.INFRA_STACKS).*.adapter, 'ansible.microsoft.ad')"
                self.assertEqual(collections["if"], declared)
                # It reads what any branch may have written, so it keeps only the workflow token.
                self.assertEqual(collections["env"], dict.fromkeys(held, ""))
                keep = next(
                    step
                    for step in action["runs"]["steps"]
                    if step.get("with", {}).get("name") == "infra-ansible-collections"
                )
                self.assertEqual(keep["if"], f"always() && {declared} && steps.collections.outputs.stored != 'true'")
                # Neither step can stop a preview or an apply, and no unchecked cache is unpacked here.
                self.assertTrue(collections["continue-on-error"] and keep["continue-on-error"])
                self.assertFalse(any("actions/cache" in step.get("uses", "") for step in action["runs"]["steps"]))

    def test_failure_diagnostics_observe_all_job_results_with_read_only_permissions(self):
        job = self.jobs["failure-diagnostics"]
        self.assertEqual(set(job["needs"]), self.jobs.keys() - {"failure-diagnostics"})
        # Without a status function GitHub adds success(), and the job would skip every failure.
        self.assertTrue(job["if"].startswith("always() && "))
        for results in [["success", "failure"], ["success", "cancelled", "skipped"]]:
            for event, cancelled in product(["pull_request", "push"], [True, False]):
                self.assertIs(
                    self.event_expression(job["if"], event, cancelled=cancelled, results=results), "failure" in results
                )
        self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write"})
        self.assertEqual(job["runs-on"], self.jobs["plans-preview"]["runs-on"])
        login, step, _ = job["steps"]
        self.assertEqual(login["uses"], "$/components/workflow/jobs/github-provider")
        self.assertTrue(login["continue-on-error"])
        self.assertEqual(step["uses"], "$/components/workflow/jobs/failure-diagnostics")
        self.assertTrue(step["continue-on-error"])
        self.assertEqual(
            set(step["env"]),
            {
                "GH_TOKEN",
                "INFRA_BOOTSTRAP",
                "INFRA_STATE_TOKEN",
                "INFRA_CONFIG_COMMIT",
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
