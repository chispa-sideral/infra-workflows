"""Run actionlint, allowing documented GitHub syntax ahead of the linter."""

import json
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    executable = shutil.which("actionlint") or str(Path.home() / "go/bin/actionlint")
    run = subprocess.run([executable, "-format", "{{json .}}"], cwd=ROOT, capture_output=True, text=True)
    errors = json.loads(run.stdout) if run.stdout.strip() else []
    remaining = []
    recognized = 0
    for error in errors:
        path = ROOT / error["filepath"]
        line = path.read_text().splitlines()[error["line"] - 1].strip()
        match = re.fullmatch(
            r"(?:- )?uses: \$/jobs/(review-gate|plans-preview|apply|report|github-provider|failure-diagnostics)", line
        )
        self_reference = (
            match
            and error["kind"] == "action"
            and "in invalid format because ref is missing." in error["message"]
            and (ROOT / "jobs" / match[1] / "action.yml").is_file()
        )
        workflow_context = (
            line
            in {
                "INFRA_IMPLEMENTATION_SHA: ${{ job.workflow_sha }}",
                "INFRA_WORKFLOW_REF: ${{ job.workflow_ref }}",
            }
            and error["kind"] == "expression"
            and error["message"].startswith('property "workflow_')
        )
        concurrency_queue = (
            line == "queue: max"
            and path.name == "infra.yml"
            and error["kind"] == "syntax-check"
            and error["message"].startswith('unexpected key "queue" for "concurrency" section')
        )
        models_perm = (
            line == "models: read"
            and error["kind"] == "syntax-check"
            and 'unknown permission scope "models"' in error["message"]
        )
        runs_on_json = line == "runs-on: ${{ fromJSON(inputs.runs-on) }}" and error["kind"] == "expression"
        if self_reference or workflow_context or concurrency_queue or models_perm or runs_on_json:
            recognized += 1
        else:
            remaining.append(error)
    if remaining or (run.returncode and not errors):
        raise SystemExit(json.dumps(remaining, indent=2) if remaining else run.stderr or run.stdout)
    print(f"Workflow checks passed; {recognized} known linter gaps for documented GitHub syntax.")


if __name__ == "__main__":
    main()
