# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "python-hcl2==8.1.4", "simplejson==3.20.2", "cryptography==46.0.5"]
# ///
"""Plan against the current consumer Git snapshot."""

from infra_workflow.contracts import encoded, sha256
from infra_workflow.execution import Executor, approved, only_stack
from infra_workflow.git_state import private_write
from infra_workflow.job import context, guarded, output


def main():
    env, prepared, area, _, boot, config = context(require_config_pin=True)
    approved(env["INFRA_SOURCE_BINDING"], prepared)
    executor = Executor(prepared, env, area / "preview", "preview", bootstrap=boot, config=config)
    specification = only_stack(prepared)
    instance = executor.stack(specification)
    preview = instance.preview(exports=executor.export_recipients)
    private_write(area / "plan.tfplan", instance.plan.read_bytes())
    document = encoded(
        {
            "source_sha": prepared["identity"]["source_sha"],
            "state_blob": executor.snapshot.blob,
            "state_commit": executor.snapshot.commit,
            "plan_sha256": preview["plan_sha256"],
            "stacks": [{"id": specification["id"], "preview": preview}],
        }
    )
    private_write(area / "review.json", document)
    output("area", str(area))
    output("plan_sha256", preview["plan_sha256"])
    output("review_sha256", sha256(document))


if __name__ == "__main__":
    guarded(main, diagnostics=True)
