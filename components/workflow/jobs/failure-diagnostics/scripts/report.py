# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "sentry-sdk==3.0.0", "cryptography==46.0.5"]
# ///
"""Send one sanitized error for each failed infrastructure job when Sentry is configured."""

import json
import os
from pathlib import Path
import re
import tempfile
from typing import cast

import sentry_sdk
from sentry_sdk import logger
from sentry_sdk.types import Event

from infra_workflow import redaction, runtime, sops
from infra_workflow.config import load_config
from infra_workflow.git_state import GitState


MANAGED_JOBS = {"trust-gate": "TRUST", "plans-preview": "PREVIEW", "scope-gate": "SCOPE", "apply": "APPLY"}
STAGES = {
    "ansible": "Ansible execution",
    "artifact_download": "artifact download",
    "artifact_upload": "artifact upload",
    "authorization": "run and review authorization",
    "broker_bootstrap": "the broker bootstrap",
    "checkout": "checkout",
    "collection_download": "an Ansible collection download",
    "github_api": "a GitHub API request",
    "odoo": "Odoo execution",
    "oidc_request": "the GitHub OIDC token request",
    "opentofu": "OpenTofu execution",
    "operation": "workflow execution",
    "provider_api": "a provider API request",
    "rejected": "workflow validation",
    "setup": "tool setup",
    "timeout": "a subprocess timeout",
    "token_exchange": "the provider token exchange",
}
LOG_ATTRIBUTES = {"job", "stage", "http.status_code", "exit_code", "run_id", "run_attempt", "sentry.environment"}


def failure_tags(raw):
    try:
        details = json.loads(raw) if len(raw) <= 256 else {}
    except (ValueError, RecursionError):
        return {}
    if not isinstance(details, dict) or details.keys() - {"stage", "exit_code", "http_status"}:
        return {}
    stage = details.get("stage")
    if not isinstance(stage, str) or stage not in STAGES:
        return {}
    tags = {"stage": stage}
    for field, tag, minimum, maximum in [
        ("exit_code", "exit_code", -255, 255),
        ("http_status", "http.status_code", 100, 599),
    ]:
        if field in details:
            number = details[field]
            if type(number) is not int or not minimum <= number <= maximum:
                return {}
            tags[tag] = str(number)
    return tags


def failure_detail(raw):
    """The job's redacted error detail: one printable line, at most 1000 characters."""
    if not isinstance(raw, str) or not 0 < len(raw) <= 1000 or not raw.isprintable():
        return None
    return raw


def scrub_log(log, _hint):
    return log | {"attributes": {key: value for key, value in log["attributes"].items() if key in LOG_ATTRIBUTES}}


def load_sentry_dsn(env):
    """Load optional Sentry DSN from `<state-repo>` `config/sentry.sops.json`."""
    if not env.get("INFRA_BOOTSTRAP") or not env.get("INFRA_STATE_TOKEN"):
        return None
    boot = runtime.bootstrap(env)
    # Once the trust gate pinned the tenant's config, a failure is reported only to the Sentry
    # project that commit names; a run whose trust gate never pinned one uses the broker's commit.
    pinned = env.get("INFRA_CONFIG_COMMIT")
    if pinned and pinned != boot.config_commit:
        return None
    with tempfile.TemporaryDirectory(dir=env.get("RUNNER_TEMP"), prefix="infra-sentry-") as workspace:
        root = Path(workspace)
        store = GitState(
            root / "git",
            env.get("GITHUB_REPOSITORY_ID", "1"),
            env.get("GITHUB_REPOSITORY", "owner/repo"),
            state_repository=boot.state_repository,
            token=env["INFRA_STATE_TOKEN"],
        )
        config = load_config(store, commit=boot.config_commit)
        if "sentry.sops.json" not in config.files:
            return None
        executable = sops.binary(root / "tools")
        data = config.decrypt_json("sentry.sops.json", executable, boot.config_age_key)
    dsn = data.get("dsn", "").strip() if isinstance(data, dict) and isinstance(data.get("dsn"), str) else ""
    if not dsn:
        return None
    redaction.protect(dsn, mask=True)
    return dsn


def _emit_failure(client, environment, common, job, tags, detail):
    stage = tags.get("stage", "job")
    title = job.replace("-", " ").capitalize() + " failed"
    title += f" during {STAGES[stage]}" if stage in STAGES else " (stage unavailable)"
    if "http.status_code" in tags:
        title += f" (HTTP {tags['http.status_code']})"
    attributes = common | {"job": job} | tags
    if detail:
        title += ": " + detail
    client.capture_event(
        {
            "message": title,
            "level": "error",
            "tags": attributes,
            "environment": environment,
            "fingerprint": ["infra-workflows", job, stage],
        }
    )
    message = title
    if stage == "authorization":
        message += ". Use Re-run all jobs to regenerate the plan and approvals for this attempt."
    logger.error(message, attributes=attributes | {"sentry.environment": environment})


def report(env):
    redaction.protect_process_secrets(env)
    failures = [
        (
            job,
            failure_tags(env.get(f"INFRA_{key}_FAILURE", "")),
            failure_detail(env.get(f"INFRA_{key}_FAILURE_DETAIL", "")),
        )
        for job, key in MANAGED_JOBS.items()
        if env.get(f"INFRA_{key}_RESULT") == "failure"
    ]
    # The hosted report also fails when it summarizes an upstream failure.
    if not failures and env.get("INFRA_REPORT_RESULT") == "failure":
        failures = [("report", {}, None)]
    if not failures:
        return
    common = {
        tag: env.get(name, "")
        for tag, name in (("run_id", "GITHUB_RUN_ID"), ("run_attempt", "GITHUB_RUN_ATTEMPT"))
        if re.fullmatch(r"[0-9]{1,20}", env.get(name, ""))
    }
    environment = "managed" if env.get("GITHUB_ACTIONS") == "true" else "local"
    try:
        dsn = load_sentry_dsn(env)
        if not dsn:
            return
        with (
            sentry_sdk.Client(
                dsn=dsn,
                environment=environment,
                default_integrations=False,
                data_collection={},
                attach_stacktrace=False,
                max_breadcrumbs=0,
                auto_session_tracking=False,
                send_client_reports=False,
                shutdown_timeout=2,
                before_send=lambda event, _: cast(
                    Event,
                    {
                        key: event[key]
                        for key in (
                            "event_id",
                            "timestamp",
                            "platform",
                            "message",
                            "level",
                            "environment",
                            "tags",
                            "fingerprint",
                        )
                        if key in event
                    },
                ),
                before_send_log=scrub_log,
            ) as client,
            sentry_sdk.new_scope() as scope,
        ):
            scope.set_client(client)
            for job, tags, detail in failures:
                _emit_failure(client, environment, common, job, tags, detail)
    except Exception:
        print("::notice::Sentry failure reporting was unavailable.")


if __name__ == "__main__":
    report(os.environ)
