"""Interfaces shared by the maintained workflow jobs."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from .contracts import Rejected, Superseded, encoded, require
from .github import GitHub, HTTPFailure


def output(name, value):
    require(
        isinstance(value, str) and "\n" not in value and "\r" not in value and len(value) <= 32768,
        "invalid shared operation output",
    )
    with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
        stream.write(name + "=" + value + "\n")


CONFIG_CHANGED = "tenant configuration changed since the trust gate; re-run all jobs"


def pinned_config_commit(config_commit, boot):
    """The trust gate's config pin, which must be the commit the broker served this job from."""
    require(bool(re.fullmatch(r"[0-9a-f]{40}", config_commit)), "pinned config commit required")
    require(config_commit == boot.config_commit, CONFIG_CHANGED)
    return config_commit


def context(*, require_config_pin=True):
    from . import runtime
    from .config import load_config
    from .execution import prepare
    from .git_state import GitState

    env = os.environ
    boot = runtime.bootstrap(env)
    config_commit = env.get("INFRA_CONFIG_COMMIT", "")
    if require_config_pin:
        pinned_config_commit(config_commit, boot)
    else:
        # The trust gate pins the commit the broker read the tenant's keys and settings from.
        config_commit = boot.config_commit
    with tempfile.TemporaryDirectory(dir=env["RUNNER_TEMP"], prefix="infra-config-") as workspace:
        store = GitState(
            Path(workspace) / "git",
            env["GITHUB_REPOSITORY_ID"],
            env["GITHUB_REPOSITORY"],
            state_repository=boot.state_repository,
            token=env["INFRA_STATE_TOKEN"],
        )
        config = load_config(store, commit=config_commit)
    github = GitHub(env["GH_TOKEN"])
    prepared, authorization = prepare(env["INFRA_CONSUMER"], env, github, config, require_binding=require_config_pin)
    area = Path(env["RUNNER_TEMP"]) / ("infra-" + prepared["identity"]["operation_id"])
    area.mkdir(mode=0o700, exist_ok=True)
    return env, prepared, area, authorization, boot, config


def failure_diagnostic(error):
    from .opentofu import ToolFailure

    if isinstance(error, ToolFailure) and error.diagnostic is not None:
        return error.diagnostic
    if isinstance(error, HTTPFailure):
        return {"stage": "github_api", "http_status": error.status}
    if isinstance(error, Rejected):
        if str(error) in {
            "authorization differs from trust-gate producer",
            "run attempt changed; rerun the complete chain",
            "source review is absent or belongs to another source/run/attempt",
            "pinned config commit required",
            CONFIG_CHANGED,
        }:
            return {"stage": "authorization"}
        return {"stage": "rejected"}
    if isinstance(error, subprocess.TimeoutExpired):
        return {"stage": "timeout"}
    return {"stage": "operation"}


def guarded(function, *, diagnostics=False):
    from . import redaction

    try:
        redaction.protect_process_secrets(os.environ)
        function()
    except Exception as error:
        from .opentofu import ToolFailure

        try:
            if isinstance(error, Superseded):
                # The job still fails; this only tells the workflow that there is no result to report.
                output("superseded", "true")
            if diagnostics:
                output("failure", encoded(failure_diagnostic(error)).decode())
                if isinstance(error, ToolFailure) and error.detail:
                    # A separate output: if the runner drops it for containing a masked value,
                    # the stage and status above still reach the diagnostics job.
                    output("failure-detail", error.detail)
        except Exception:
            # The original failure still determines the job outcome.
            pass
        message = (
            str(error)
            if isinstance(error, (Rejected, HTTPFailure, ToolFailure))
            else "Infrastructure failed (" + type(error).__name__ + "); inspect the run result."
        )
        print("::error::" + message.replace("\n", " ").replace("\r", " "), file=sys.stderr)
        raise SystemExit(1) from None
