# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "python-hcl2==8.1.4", "simplejson==3.20.2", "cryptography==46.0.5"]
# ///
"""Stage-owned native operation; no approval is manufactured here."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from infra_workflow import sops, state_codec
from infra_workflow.contracts import encoded, require, sha256, source_path
from infra_workflow.execution import Executor, approved, execution_copy, only_stack, reject_private_evidence
from infra_workflow.git_state import private_write
from infra_workflow.job import context, guarded, output
from infra_workflow.opentofu import ToolFailure, command, process_environment
from infra_workflow.review import review_document


def reviewed_plan(directory, prepared, plan_sha256, source_sha, review_sha256):
    """The downloaded saved plan and its review, only when they are the approved ones."""
    directory = Path(directory)
    plan = (directory / "plan.tfplan").read_bytes()
    review = review_document((directory / "review.json").read_bytes(), review_sha256)
    require(
        isinstance(review, dict) and source_sha == prepared["identity"]["source_sha"] == review.get("source_sha"),
        "approved preview belongs to another source",
    )
    require(sha256(plan) == plan_sha256 == review.get("plan_sha256"), "saved plan differs from the approved plan")
    return plan, review


class Apply(Executor):
    def _desired_exports(self, state):
        state_outputs = state.get("outputs", {})
        desired = {}
        for name, recipients in self.export_recipients.items():
            if name not in state_outputs:
                continue
            require(state_outputs[name].get("sensitive") is True, "exported output must be marked sensitive")
            desired[f"{self.store.outputs_prefix}{name}.sops.json"] = (state_outputs[name]["value"], recipients)
        return desired

    def _publish_state(self, instance, raw, recovery_file, *, outputs=None, remove_outputs=(), exports_pending=False):
        view = instance.run("show", "-json", str(self.state_file)).stdout
        self._state_view = (sha256(raw), view)
        encrypted = state_codec.encrypt_state(self.executable, raw, state_codec.load(view), self.recipients)
        published = self.store.publish(
            self.snapshot, encrypted, outputs=outputs, remove_outputs=remove_outputs, exports_pending=exports_pending
        )
        recovery_file.unlink()
        return published

    def publish(self, instance, recovery_file, *, apply_succeeded=True):
        if not self.state_file.is_file():
            return self.snapshot
        raw = self.state_file.read_bytes()
        state = state_codec.load(raw)
        initial = state_codec.load(self.initial) if self.initial is not None else None
        state_recipients_changed = bool(self.snapshot.blob) and (
            state_codec.sops_recipients(self.store.read(self.snapshot)) != set(self.recipients)
        )
        state_changed = (
            initial is None
            or state_recipients_changed
            or {k: v for k, v in state.items() if k != "serial"} != {k: v for k, v in initial.items() if k != "serial"}
        )
        if state_changed:
            private_write(recovery_file, sops.encrypt_recovery(self.executable, raw, self.recipients))
        if not apply_succeeded:
            if not state_changed:
                return self.snapshot
            pending = bool(self.export_recipients or self.snapshot.outputs or self.snapshot.exports_pending)
            return self._publish_state(instance, raw, recovery_file, exports_pending=pending)
        desired = self._desired_exports(state)
        existing = dict(self.snapshot.outputs)
        stale = sorted(set(existing) - set(desired))
        if state_changed:
            outputs = {
                path: state_codec.encrypt_output(self.executable, value, recipients)
                for path, (value, recipients) in desired.items()
            }
            return self._publish_state(instance, raw, recovery_file, outputs=outputs, remove_outputs=stale)
        refresh_all = self.snapshot.exports_pending
        changed_outputs = {
            path: state_codec.encrypt_output(self.executable, value, recipients)
            for path, (value, recipients) in desired.items()
            if refresh_all
            or path not in existing
            or state_codec.sops_recipients(self.store.read_blob(existing[path])) != set(recipients)
        }
        if not changed_outputs and not stale and not refresh_all:
            return self.snapshot
        return self.store.publish(self.snapshot, None, outputs=changed_outputs, remove_outputs=stale)

    def apply(self, plan, review, result, recovery):
        specification = only_stack(self.prepared)
        instance = self.stack(specification, expected=review["state_blob"])
        result["state_setup"] = {"status": "succeeded", "blob": self.snapshot.blob}
        private_write(instance.plan, plan)
        outcome = {
            "id": specification["id"],
            "apply": "unknown",
            "readback": "not_run",
            "effects": "unknown",
            "resources": [],
            "plan_sha256": sha256(plan),
        }
        result["stacks"].append(outcome)
        self._state_view = None
        try:
            instance.apply()
            outcome["apply"] = "succeeded"
        finally:
            try:
                published = self.publish(instance, recovery, apply_succeeded=(outcome["apply"] == "succeeded"))
                result["state_setup"]["published_blob"] = published.blob
            finally:
                try:
                    snapshot, self._state_view = self._state_view, None
                    view = None
                    if snapshot is not None and self.state_file.is_file():
                        state_digest, candidate = snapshot
                        if sha256(self.state_file.read_bytes()) == state_digest:
                            view = candidate
                    resources = instance.resources(view)
                    values = {k: v for k, v in instance.outputs().items() if k not in self.export_recipients}
                    outcome.update(readback="succeeded", resources=resources, outputs=values)
                    if outcome["apply"] == "succeeded":
                        outcome["effects"] = "resources_present"
                except Exception:
                    outcome["readback"] = "failed"
        require(outcome["readback"] == "succeeded", "apply succeeded but state readback failed")
        results = {specification["id"]: values}
        if self.prepared["specification"].get("verification") is not None:
            self.verify(results, review, result)
        return results, published

    def verify(self, results, review, receipt):
        """Classify only fixed failure boundaries; child output remains private."""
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
            credentials = self.provider_credentials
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
            reject_private_evidence(response.stdout, credentials)
            failure = "invalid_json"
            evidence = json.loads(response.stdout)
            failure = "invalid_evidence"
            require(
                isinstance(evidence, dict) and evidence.get("passed") is True, "consuming verification did not pass"
            )
        except Exception:
            receipt["verification"] = {"status": "failed", "failure": failure}
            raise
        receipt["verification"] = {"status": "succeeded", "evidence": evidence}


def main():
    env, prepared, area, _, boot, config = context(require_config_pin=True)
    require(prepared["identity"]["operation"] == "apply", "only the authorized branch may apply")
    approved(env["INFRA_SOURCE_BINDING"], prepared)
    plan, review = reviewed_plan(
        env["INFRA_PLAN_DIRECTORY"],
        prepared,
        env["INFRA_PLAN_SHA256"],
        env["INFRA_REVIEWED_SOURCE_SHA"],
        env["INFRA_REVIEW_SHA256"],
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
        values, published = executor.apply(plan, review, result, area / "recovery.sops.json")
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
