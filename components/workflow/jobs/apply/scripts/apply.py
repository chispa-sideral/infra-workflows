# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "python-hcl2==8.1.4", "simplejson==3.20.2", "cryptography==46.0.5"]
# ///
"""Stage-owned operation of every declared stack; no approval is manufactured here."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from infra_workflow import broker_client, sops, state_codec
from infra_workflow.contracts import encoded, require, sha256, source_path
from infra_workflow.execution import Executor, approved, execution_copy, reject_private_evidence, state_name
from infra_workflow.git_state import private_write
from infra_workflow.job import context, guarded, output
from infra_workflow.opentofu import ToolFailure, command, process_environment
from infra_workflow.review import review_document, reviewed_stacks
from infra_workflow.source import ADAPTERS


def reviewed_plans(directory, prepared, source_sha, review_sha256):
    """Every downloaded saved plan by stack ID, and their review, only when they are the approved ones."""
    directory = Path(directory)
    review = review_document((directory / "review.json").read_bytes(), review_sha256)
    entries = reviewed_stacks(prepared, review)
    require(source_sha == review["source_sha"], "approved preview belongs to another source")
    plans = {}
    for entry in entries:
        path = directory / f"{entry['id']}.plan"
        plan = path.read_bytes() if path.is_file() else b""
        require(sha256(plan) == entry["preview"]["plan_sha256"], "saved plan differs from the approved plan")
        plans[entry["id"]] = plan
    return plans, review


class Apply(Executor):
    def _desired_exports(self, raw):
        state_outputs = {} if raw is None else state_codec.load(raw).get("outputs", {})
        desired = {}
        for name, recipients in self.export_recipients.items():
            if name not in state_outputs:
                continue
            require(state_outputs[name].get("sensitive") is True, "exported output must be marked sensitive")
            desired[self.export_path(name)] = (state_outputs[name]["value"], recipients)
        return desired

    def _reconcile_exports(self, stack, raw, refresh):
        """The files to write and to remove after `stack` succeeded, and whether exports stay pending.

        Only the last stack that can export removes files and clears the pending marker: before it, a file
        may belong to a stack that has not run yet. An earlier stack that writes a file sets the marker, as
        it may have taken the file over from a later one; if the run stops, the next one writes all again.
        """
        desired = self._desired_exports(raw)
        outputs = {
            path: state_codec.encrypt_output(self.executable, value, recipients)
            for path, (value, recipients) in desired.items()
            if refresh or not self.exported_to(path, recipients)
        }
        *earlier, last = [other for other in self.stacks if ADAPTERS[other["adapter"]].EXPORTS]
        if stack["id"] != last["id"]:
            return outputs, [], bool(outputs) or self.snapshot.exports_pending
        produced = set(desired).union(*(self._desired_exports(self.states[other["id"]]) for other in earlier))
        produced |= {self.export_path(name) for other in self.stacks for name in other.get("runtime_keys", {})}
        return outputs, sorted(set(dict(self.snapshot.outputs)) - produced), False

    def deliver_runtime_keys(self, review):
        """Have the reviewed runtime keys minted, and publish each encrypted to its export's recipients.

        Before any stack runs. The broker takes one such request per job, so it is made even when no key
        is due: the code of a stack can then not make it instead.
        """
        if not any("runtime_keys" in stack for stack in self.stacks):
            return
        due = []
        for stack, entry in zip(self.stacks, review["stacks"], strict=True):
            for name, key in self.runtime_keys_due(stack).items():
                require(
                    key in entry["preview"]["effects"]["resources"], "a runtime key is due that the review did not show"
                )
                due.append(name)
        broker = broker_client.managed(self.env.get("INFRA_BROKER", ""), self.env.get("INFRA_WORKFLOW_REF", ""))
        keys = broker_client.runtime_keys(broker, self.env, due, self.identity["source_sha"])
        self.private_values.append(keys)
        if keys:
            outputs = {
                self.export_path(name): state_codec.encrypt_output(self.executable, key, self.export_recipients[name])
                for name, key in keys.items()
            }
            self.snapshot = self.store.publish(
                self.snapshot, {}, outputs=outputs, exports_pending=self.snapshot.exports_pending
            )

    def publish(self, stack, instance, recovery, *, succeeded):
        """Store what `stack` changed, on top of what this run last published."""
        stack_id, name = stack["id"], state_name(stack)
        before = self.states.get(stack_id)
        raw = instance.state_file.read_bytes() if instance.state_file and instance.state_file.is_file() else before
        changed = raw is not None and (
            before is None
            or state_codec.sops_recipients(self.store.read(self.snapshot, name)) != set(self.recipients)
            or instance.state_changed(before, raw)
        )
        recovery_file = Path(recovery) / f"{stack_id}.sops.json"
        if changed:
            recovery_file.parent.mkdir(mode=0o700, exist_ok=True)
            private_write(recovery_file, sops.encrypt_recovery(self.executable, raw, self.recipients))
        outputs, stale, pending = {}, [], self.snapshot.exports_pending
        if instance.EXPORTS and succeeded:
            outputs, stale, pending = self._reconcile_exports(stack, raw, changed or self.refresh_exports)
        elif instance.EXPORTS and changed:
            pending = bool(self.export_recipients or self.snapshot.outputs or pending)
        if not changed and not outputs and not stale and pending == self.snapshot.exports_pending:
            return
        states = {name: instance.encrypt_state(self.executable, raw, self.recipients)} if changed else {}
        self.snapshot = self.store.publish(
            self.snapshot, states, outputs=outputs, remove_outputs=stale, exports_pending=pending
        )
        if changed:
            self.states[stack_id] = raw
            recovery_file.unlink()

    def apply(self, plans, review, result, recovery):
        """Apply the approved plans in order and stop at the first failure.

        Each stack's state is published when its own turn ends, whatever its outcome, so a later stack's
        failure cannot lose an earlier one's.
        """
        require(self.state_blobs() == review["state_blobs"], "consumer state differs from the reviewed snapshot")
        result["state_setup"] = {"status": "succeeded", "blobs": self.state_blobs()}
        result["stacks"] = [
            {
                "id": stack["id"],
                "apply": "not_run",
                "readback": "not_run",
                "effects": "none",
                "resources": [],
                "plan_sha256": sha256(plans[stack["id"]]),
            }
            for stack in self.stacks
        ]
        # A marker left by an earlier failure makes every exporting stack write its exports again.
        self.refresh_exports = self.snapshot.exports_pending
        self.deliver_runtime_keys(review)
        results = {}
        for stack, outcome in zip(self.stacks, result["stacks"], strict=True):
            try:
                results[stack["id"]] = self._apply_stack(stack, plans[stack["id"]], outcome, recovery)
            finally:
                result["state_setup"]["published_blobs"] = self.state_blobs()
                self.discard(stack)
        if self.prepared["specification"].get("verification") is not None:
            self.verify(results, review, result)
        return results, self.snapshot

    def _apply_stack(self, stack, plan, outcome, recovery):
        instance = self.stack(stack)
        instance.open_plan(plan, self.executable, self.identity_key)
        outcome.update(apply="unknown", effects="unknown")
        values = {}
        try:
            instance.apply()
            outcome["apply"] = "succeeded"
        finally:
            try:
                self.publish(stack, instance, recovery, succeeded=(outcome["apply"] == "succeeded"))
            finally:
                try:
                    resources = instance.resources()
                    hidden = self.export_recipients if instance.EXPORTS else {}
                    values = {k: v for k, v in instance.outputs().items() if k not in hidden}
                    outcome.update(readback="succeeded", resources=resources, outputs=values)
                    if outcome["apply"] == "succeeded":
                        outcome["effects"] = "resources_present"
                except Exception:
                    outcome["readback"] = "failed"
        require(outcome["readback"] == "succeeded", "apply succeeded but state readback failed")
        return values

    def verify(self, results, review, receipt):
        """Classify only fixed failure boundaries; child output remains private.

        The verifier sees every stack's results, so it gets logins only when they are those of the one
        declared stack, never several stacks' combined.
        """
        receipt["verification"] = {"status": "unknown"}
        failure = "preparation_failed"
        try:
            verification = self.prepared["specification"]["verification"]
            path = self.scratch / "verification-input.json"
            path.write_bytes(
                encoded(
                    {
                        "operation": self.identity["operation"],
                        "outputs": results,
                        "context": {"github.repository_id": self.identity["repository_id"]},
                        "specification": self.prepared["specification"],
                        "preview": review,
                    }
                )
            )
            path.chmod(0o600)
            credentials = self.provider_credentials[self.stacks[0]["id"]] if len(self.stacks) == 1 else {}
            environment = process_environment(self.env) | credentials
            with tempfile.TemporaryDirectory(prefix="verify-", dir=self.scratch) as area:
                root = execution_copy(self.prepared, Path(area) / "source")
                args = [sys.executable, str(source_path(root, verification["file"])), str(path)]
                failure = "verification_failed"
                try:
                    response = command(args, root, environment)
                except ToolFailure:
                    failure = "process_failed"
                    raise
                except subprocess.TimeoutExpired:
                    failure = "process_timeout"
                    raise
                except OSError:
                    failure = "process_start_failed"
                    raise
            failure = "evidence_too_large"
            require(len(response.stdout) <= 65536, "verification evidence exceeds limit")
            failure = "private_evidence_rejected"
            reject_private_evidence(response.stdout, *self.private_values)
            failure = "invalid_json"
            evidence = json.loads(response.stdout)
            failure = "invalid_evidence"
            require(
                isinstance(evidence, dict) and evidence.get("passed") is True, "consuming verification did not pass"
            )
            # Again in the form the receipt stores: the verifier may have escaped a value differently.
            failure = "private_evidence_rejected"
            reject_private_evidence(encoded(evidence), *self.private_values)
        except Exception:
            receipt["verification"] = {"status": "failed", "failure": failure}
            raise
        receipt["verification"] = {"status": "succeeded", "evidence": evidence}


def main():
    env, prepared, area, _, boot, config = context(require_config_pin=True)
    require(prepared["identity"]["operation"] == "apply", "only the authorized branch may apply")
    approved(env["INFRA_SOURCE_BINDING"], prepared)
    plans, review = reviewed_plans(
        env["INFRA_PLAN_DIRECTORY"], prepared, env["INFRA_REVIEWED_SOURCE_SHA"], env["INFRA_REVIEW_SHA256"]
    )
    output("area", str(area))
    identity = prepared["identity"]
    result = {
        "schema_version": 1,
        "identity": identity,
        "phase": "apply",
        **{key: identity[key] for key in ["repository_id", "operation_id", "run_id", "run_attempt"]},
        "inventory": {"complete": False},
        "source_binding": prepared["binding"],
        "status": "unknown",
        "state_setup": None,
        "stacks": [],
        "verification": {"status": "not_run"},
    }
    try:
        executor = Apply(prepared, env, area / "apply", "apply", bootstrap=boot, config=config)
        values, published = executor.apply(plans, review, result, area / "recovery")
        output("outputs", encoded(values).decode())
        output("state-commit", published.commit)
        output("state-blob", published.blob)
        result["status"] = "succeeded"
        result["inventory"]["complete"] = True
    except Exception:
        result["status"] = "failed"
        raise
    finally:
        private_write(area / "apply-receipt.json", encoded(result))


if __name__ == "__main__":
    guarded(main, diagnostics=True)
