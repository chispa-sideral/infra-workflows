# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "python-hcl2==8.1.4", "cryptography==46.0.5"]
# ///
"""Isolated source and effects review gate."""

import sys

from infra_workflow.job import guarded
from infra_workflow.reviewer import decide, prepare_review, run_codex

MODES = {
    "prepare": prepare_review,
    "run-codex": run_codex,
    "decide": decide,
}


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode not in MODES:
        raise SystemExit("expected one argument: prepare, run-codex, or decide")
    guarded(MODES[mode])
