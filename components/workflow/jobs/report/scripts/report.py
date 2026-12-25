# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3"]
# ///
"""Human-readable run/PR results, published without model or cloud credentials."""

import html
import json
import os
from pathlib import Path
import re

from infra_workflow.contracts import require
from infra_workflow.github import GitHub


STAGES = {
    "trust-gate": "Trust gate",
    "plans-preview": "Infrastructure preview",
    "scope-gate": "Scope gate",
    "apply": "Apply",
}
FILES = {
    "source-decision": "decision.json",
    "review": "review.json",
    "effects-decision": "decision.json",
    "apply-receipt": "apply-receipt.json",
}


def text(value, limit=2000):
    value = str(value)[:limit].replace("@", "＠")
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", html.escape(value)).replace("\r", "").replace("\n", " ")


def stage_rows(stages, preview_only):
    passed = True
    lines = []
    for key, label in STAGES.items():
        stage = stages.get(key, {"result": "skipped"})
        decision = stage.get("outputs", {}).get("decision", "—")
        outcome = stage["result"]
        if key == "apply" and preview_only:
            outcome = "not run — PRs cannot " + key
        else:
            passed = (
                passed and outcome == "success" and (key not in {"trust-gate", "scope-gate"} or decision == "approve")
            )
        lines.append(f"{label} | {text(outcome)} | {text(decision)}")
    return lines, passed


def changed(change):
    return change["actions"] != ["no-op"] or change.get("importing") or "previous_address" in change


def stack_changes(stacks):
    """Every proposed change; with several stacks each address starts with its stack's ID."""
    for stack in stacks:
        prefix = stack["id"] + ": " if len(stacks) > 1 else ""
        for change in stack["preview"]["effects"]["resources"]:
            if changed(change):
                yield change | {"address": prefix + change["address"]}


def change_rows(changes):
    lines = ["", "### Proposed infrastructure", "", "Resource | Action", "--- | ---"]
    for change in changes[:40]:
        actions = list(change["actions"])
        if change.get("importing"):
            actions.insert(0, "import (adopt existing resource)")
        if "previous_address" in change:
            actions.insert(0, "move from " + change["previous_address"])
        lines.append(f"{text(change['address'], 200)} | {text(', '.join(actions), 400)}")
    if len(changes) > 40:
        lines.append(f"… | {len(changes) - 40} more in the plan review")
    return lines


def preview_rows(previews, changes, no_changes):
    if not previews:
        return []
    lines = []
    if changes:
        lines += change_rows(changes)
    elif not no_changes:
        lines += [
            "",
            "**Infrastructure preview:** "
            + (
                "No resource changes."
                if all(preview["status"] == "no_changes" for preview in previews)
                else "See preview status and limitations in the plan review."
            ),
        ]
    if any(preview.get("drift_observed") for preview in previews):
        lines += ["", "**Provider drift observed.** See the plan review."]
    if any(preview.get("limitations") for preview in previews):
        lines += ["", "**Preview limitations.** See the plan review."]
    return lines


def decision_rows(name, label, record, no_changes):
    lines = []
    for attempt in record.get("attempts", []):
        lines += ["", f"{label} skipped {text(attempt)}"]
    if record.get("reviewer"):
        lines += ["", f"{label} reviewer: {text(record['reviewer'])}"]
    failure = record.get("failure")
    if failure:
        lines += ["", f"**{label} failed:** {text(failure)}"]
    decision = record.get("decision")
    if not decision:
        return lines
    lines += ["", f"### {label} · {text(decision['decision'])}", ""]
    if name == "source-decision":
        lines.append("**Execution safety:** " + text(decision["safety_assessment"]))
    elif no_changes and decision["decision"] == "approve" and not failure:
        return lines + ["**No infrastructure changes.**"]
    else:
        lines += [
            "**Scope:** " + text(decision["scope_assessment"]),
            "",
            "**Effects:** " + text(decision["effects_assessment"]),
        ]
    if name == "effects-decision" or decision["decision"] != "approve":
        lines += ["", *["- " + text(reason, 700) for reason in decision["reasons"][:5]]]
    return lines


def resource_result(stack, stateful):
    """What a stack's readback counted; a tool without state knows only what its own run did."""
    resources = stack.get("resources", [])
    if stateful:
        return f"{len(resources)} managed resources remain."
    if stack["readback"] != "succeeded":
        return "what it changed is unknown."
    changes = sum(resource["actions"] == ["update"] for resource in resources)
    failures = sum(resource["actions"] == ["failed"] for resource in resources)
    return f"{changes} of {len(resources)} task results are changes" + (
        f", {failures} failed with unknown effect." if failures else "."
    )


def result_rows(actual):
    if not actual:
        return []
    lines = [
        "",
        "### Actual result",
        "",
        f"Apply operation: **{text(actual['status'])}**. "
        f"Consuming verification: **{text(actual.get('verification', {}).get('status', 'not_run'))}**.",
    ]
    if actual.get("stacks"):
        lines.append("")
    stateful = (actual.get("state_setup") or {}).get("blobs", {})
    for stack in actual.get("stacks", []):
        if stack["apply"] == "not_run":
            lines.append(f"- {text(stack['id'])}: not applied.")
            continue
        lines.append(
            f"- {text(stack['id'])}: apply {text(stack['apply'])}, readback {text(stack['readback'])}; "
            + resource_result(stack, stack["id"] in stateful)
        )
    return lines


def render(env, stages, records):
    preview_only = env["GITHUB_EVENT_NAME"] == "pull_request"
    url = f"https://github.com/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
    lines = [
        "## Infrastructure " + ("preview" if preview_only else "deployment"),
        "",
        f"Source `{env['INFRA_SOURCE_SHA'][:12]}` · [Run and receipts]({url})",
        "",
        "Stage | Result | Decision",
        "--- | --- | ---",
    ]
    rows, passed = stage_rows(stages, preview_only)
    lines += rows
    stacks = records.get("review", {}).get("stacks", [])
    previews = [entry["preview"] for entry in stacks]
    changes = list(stack_changes(stacks))
    no_changes = (
        bool(previews)
        and not changes
        and all(
            preview["status"] == "no_changes" and not preview.get("drift_observed") and not preview.get("limitations")
            for preview in previews
        )
    )
    lines += preview_rows(previews, changes, no_changes)
    for name, label in [("source-decision", "Trust gate"), ("effects-decision", "Scope gate")]:
        lines += decision_rows(name, label, records.get(name, {}), no_changes)
    lines += result_rows(records.get("apply-receipt"))
    if not passed:
        lines += [
            "",
            "**The operation did not complete.** Failed/skipped stages above preserve the distinction "
            "between a missing decision, preview failure and acknowledged apply effects.",
        ]
    if preview_only:
        lines += [
            "",
            "This is a preview, not an apply authorization. Merge to the authorized branch starts "
            "a fresh preview and review before apply; this PR's plan is never reused.",
        ]
    return "\n".join(lines) + "\n", passed


def record(path):
    data = path.read_bytes()
    require(len(data) <= 2097152, "result artifact exceeds limit")
    return json.loads(data)


def collect(root):
    """Records from this run attempt's artifacts, each downloaded to `root/<kind>/`."""
    records = {}
    for kind, filename in FILES.items():
        directory = Path(root) / kind
        if (directory / filename).is_file():
            records[kind] = record(directory / filename)
        elif kind.endswith("decision") and (directory / "failure.json").is_file():
            records[kind] = record(directory / "failure.json")
    return records


def publish(client, env, body):
    repository = env["GITHUB_REPOSITORY"]
    if env["GITHUB_EVENT_NAME"] == "pull_request":
        event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
        number = event["number"]
        pr = client.get(f"repos/{repository}/pulls/{number}")
        # A slow old run must not overwrite the result of a newer PR revision.
        if (
            pr["head"]["sha"] != env["INFRA_SOURCE_SHA"]
            or pr["state"] != "open"
            or str(pr["head"].get("repo", {}).get("id")) != env["GITHUB_REPOSITORY_ID"]
        ):
            return []
        targets = [number]
    else:
        targets = [
            pr["number"]
            for pr in client.pages(f"repos/{repository}/commits/{env['INFRA_SOURCE_SHA']}/pulls")
            if pr.get("merged_at") and pr.get("merge_commit_sha") == env["INFRA_SOURCE_SHA"]
        ]
    for number in targets:
        marker = f"<!-- infra-workflows:{env['GITHUB_REPOSITORY_ID']}:{number} -->"
        content = marker + "\n" + body
        comments = [
            comment
            for comment in client.pages(f"repos/{repository}/issues/{number}/comments")
            if comment["user"]["login"] == "github-actions[bot]" and marker in comment["body"]
        ]
        if comments:
            client.write(f"repos/{repository}/issues/comments/{comments[-1]['id']}", content, "PATCH")
        else:
            client.write(f"repos/{repository}/issues/{number}/comments", content)
    return targets


def main():
    env = os.environ
    stages = json.loads(env["INFRA_STAGES"])
    client = GitHub(env["GH_TOKEN"])
    records = collect(env["INFRA_RECORDS"])
    body, passed = render(env, stages, records)
    Path(env["GITHUB_STEP_SUMMARY"]).write_text(body)
    publish(client, env, body)
    if not passed:
        raise RuntimeError("Infrastructure operation did not complete; see the run summary or PR comment")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("::error::Infrastructure reporting failed or operation incomplete; see run summary and stage outcomes")
        raise SystemExit(1)
