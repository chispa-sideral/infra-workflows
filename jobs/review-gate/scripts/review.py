# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "python-hcl2==8.1.4", "cryptography==46.0.5"]
# ///
"""Isolated source and effects review gate."""

import sys

from shared.job import guarded
from shared.reviewer import decide, prepare_review, run_github_models

MODES = {
    "prepare": prepare_review,
    "github-models": run_github_models,
    "decide": decide,
}


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode not in MODES:
        raise SystemExit("expected one argument: prepare, github-models, or decide")
    guarded(MODES[mode])
