"""Trusted model packet preparation, adapter execution, and validation for both gate jobs."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from . import redaction, sops
from .config import reviewer_pair
from .contracts import Rejected, encoded, require, sha256, source_path
from .git_state import private_write
from .issued import login_names
from .job import context, output
from .opentofu import process_environment
from .review import adapter_result, decision_schema, effects_packet, prompt, review_document, validate

CLAUDE_KEYLESS_PLACEHOLDER = "keyless"
CODEX_CUSTOM_PROVIDER = "infra_custom"
CLI_LOCKS = Path(__file__).resolve().parents[1] / "jobs/review-gate"


def _codex_config_toml(base_url):
    return (
        f'model_provider = "{CODEX_CUSTOM_PROVIDER}"\n\n'
        f"[model_providers.{CODEX_CUSTOM_PROVIDER}]\n"
        'name = "Configured OpenAI-compatible endpoint"\n'
        f"base_url = {json.dumps(base_url)}\n"
        'wire_api = "responses"\n'
        "requires_openai_auth = false\n"
    )


def preview_review(path, review_sha256):
    """The planner's redacted review JSON, downloaded from this run's review artifact."""
    return review_document(Path(path).read_bytes(), review_sha256)


def _load_reviewer_secrets(config, area, config_age_key):
    if "reviewer.sops.json" not in config.files:
        return {}
    executable = sops.binary(area / "tools")
    data = config.decrypt_json("reviewer.sops.json", executable, config_age_key)
    require(isinstance(data, dict), "config/reviewer.sops.json must be a JSON object")
    return data


def _require_secret(secrets, key, label):
    value = secrets.get(key)
    require(
        isinstance(value, str) and 0 < len(value.strip()) < 4096 and "\n" not in value and "\r" not in value,
        f"missing or invalid {label} in config/reviewer.sops.json",
    )
    token = value.strip()
    redaction.protect(token, mask=True)
    return token


def _claude_credential(secrets):
    oauth = bool(secrets.get("claude_oauth_token"))
    require(
        oauth != bool(secrets.get("anthropic_api_key")),
        "config/reviewer.sops.json must set exactly one of claude_oauth_token or anthropic_api_key",
    )
    key = "claude_oauth_token" if oauth else "anthropic_api_key"
    return ("CLAUDE_CODE_OAUTH_TOKEN" if oauth else "ANTHROPIC_API_KEY"), _require_secret(secrets, key, key)


def selections(preferences):
    """Ordered `adapter/model:effort` entries as `(label, adapter, model, effort)`."""
    return [(entry, *reviewer_pair(entry), entry.rsplit(":", 1)[1]) for entry in preferences]


def prepare_review():
    """Prepare the packet and run the selected reviewer, or the ordered list, to a decision.

    Every reviewer runs as a child process with an allowlisted environment, so no model-driven
    process sees the job's OIDC request variables, its tokens or the brokered credentials.
    """
    env = os.environ
    phase = env["INFRA_REVIEW_PHASE"]
    require(phase in {"source", "effects"}, "invalid security review phase")
    try:
        env, review_packet, area, authorization, boot, config = context(require_config_pin=(phase == "effects"))
    except Rejected as error:
        # No operation area exists yet. The report reads the reason, such as a refused scope, from this record.
        area = Path(tempfile.mkdtemp(dir=env["RUNNER_TEMP"], prefix="infra-rejected-"))
        private_write(area / "failure.json", encoded({"failure": str(error), "attempts": []}))
        output("area", str(area))
        raise
    approved_scope = review_packet.get("approved_scope")
    require(
        isinstance(approved_scope, dict) and "effective_reviewer" in approved_scope,
        "approved scope effective reviewer missing",
    )
    requested = approved_scope["effective_reviewer"]
    proposed = approved_scope.get("reviewer")
    if proposed != requested:
        config.preferences(proposed)
    entries = selections(config.preferences(requested))
    if not entries:
        # A single reviewer has no effort and may leave the model to the adapter's default.
        adapter, model, _ = config.resolve_reviewer(requested)
        entries = [(f"{adapter}:{model}" if model else adapter, adapter, model, "")]
    if phase == "effects":
        review = preview_review(env["INFRA_REVIEW_FILE"], env["INFRA_REVIEW_SHA256"])
        review_packet = effects_packet(review_packet, review, env["INFRA_REVIEW_SHA256"])
    else:
        output("authorization", authorization)
        output("config_commit", config.config_commit)
        # What the later jobs install and which logins they ask for.
        stacks = review_packet["specification"]["stacks"]
        output("stacks", encoded(stacks).decode())
        for job in ("preview", "apply"):
            output(f"{job}_logins", encoded(login_names(stacks, config.issued_logins.get(job, ()))).decode())
    packet_data = encoded(review_packet)
    review_file = area / "review-packet.json"
    review_file.write_bytes(packet_data)
    review_file.chmod(0o600)
    output("area", str(area))
    output("packet_sha256", sha256(packet_data))
    schema_file = area / "decision-schema.json"
    schema_file.write_text(json.dumps(decision_schema(phase)), encoding="utf-8")
    schema_file.chmod(0o600)
    run_preferences(area, config, boot, entries, requested is None and config.inherited_reviewers, review_packet)


def decide():
    env = os.environ
    root = Path(env["RUNNER_TEMP"])
    area = source_path(root, Path(env["INFRA_REVIEW_AREA"]).name, directory=True)
    packet_data = source_path(area, "review-packet.json").read_bytes()
    require(sha256(packet_data) == env["INFRA_REVIEW_PACKET_SHA256"], "prepared review packet changed")
    review_packet = json.loads(packet_data)
    identity = review_packet["identity"]
    require(
        review_packet["phase"] == env["INFRA_REVIEW_PHASE"]
        and identity["run_id"] == env["GITHUB_RUN_ID"]
        and identity["run_attempt"] == env["GITHUB_RUN_ATTEMPT"]
        and area.name == "infra-" + identity["operation_id"],
        "review packet belongs to another operation",
    )
    record = json.loads(source_path(area, "decision.json").read_bytes())
    validate(record["decision"], review_packet)
    publish_decision(record["decision"], review_packet)


def publish_decision(decision, review_packet):
    output("decision", decision["decision"])
    if review_packet["phase"] == "source":
        output("binding", review_packet["binding"])
    else:
        # Apply runs only the saved plans named in the review with this digest, of this source.
        output("review_sha256", review_packet["preview"]["review_sha256"])
        output("source_sha", review_packet["identity"]["source_sha"])


def terminal_result(adapter, result):
    """Only the CLI's terminal error envelope can authorize another attempt.

    A rejection names the class of the failure in fixed words, never the CLI's own text.
    """
    status = failure = None
    if adapter == "claude":
        event = json.loads(result.stdout)
        require(isinstance(event, dict) and event.get("type") == "result", "invalid Claude result")
        if result.returncode == 0 and event.get("is_error") is False and not event.get("api_error_status"):
            return json.dumps(event.get("structured_output")), None
        if result.returncode == 1 and event.get("is_error") is True and "structured_output" not in event:
            status = event.get("api_error_status")
            # The CLI sets a null status when a request got no HTTP answer.
            null_status = "api_error_status" in event and status is None
            failure = "transport/connection error" if null_status else "no HTTP status"
    else:
        events = [json.loads(line) for line in result.stdout.splitlines()]
        require(events and all(isinstance(e, dict) for e in events), "invalid Codex events")
        messages = [
            e["item"]["text"]
            for e in events
            if e.get("type") == "item.completed" and e["item"]["type"] == "agent_message"
        ]
        terminal = events[-1]
        require(
            not any(e.get("type") in {"turn.completed", "turn.failed"} for e in events[:-1]),
            "conflicting Codex results",
        )
        if result.returncode == 0 and terminal.get("type") == "turn.completed" and messages:
            require(len(messages) == 1, "ambiguous Codex decision")
            return messages[0], None
        if result.returncode == 1 and terminal.get("type") == "turn.failed" and not messages:
            failure = "no HTTP status"
            message = terminal["error"]["message"]
            match = re.match(r"(?:exceeded retry limit, last status: |unexpected status )(\d{3})\b", message)
            if match:
                status = int(match[1])
    if status == 429:
        return None, "rate limited"
    if status in (500, 502, 503, 504, 529):
        return None, "provider unavailable"
    if status is not None:
        failure = f"HTTP {status}" if type(status) is int and 100 <= status <= 599 else "invalid HTTP status"
    raise Rejected(f"{adapter} review did not complete" + (f" ({failure})" if failure else ""))


def attempt(binary, adapter, model, effort, endpoint, secrets, area, packet):
    with tempfile.TemporaryDirectory(dir=area) as home:
        env = process_environment(os.environ) | {"HOME": home}
        schema = area / "decision-schema.json"
        if adapter == "claude":
            env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
            # Custom endpoint access can arrive just after the runner starts. Retry within this reviewer.
            env["CLAUDE_CODE_MAX_RETRIES"] = "4" if endpoint.base_url else "0"
            if endpoint.base_url:
                env.update(ANTHROPIC_BASE_URL=endpoint.base_url, ANTHROPIC_API_KEY=CLAUDE_KEYLESS_PLACEHOLDER)
            else:
                key, token = _claude_credential(secrets)
                env[key] = token
            args = [
                "-p",
                *(["--model", model] if model else []),
                *(["--effort", effort] if effort else []),
                "--output-format",
                "json",
                "--json-schema",
                schema.read_text(),
                "--tools",
                "",
                "--setting-sources",
                "user",
                "--strict-mcp-config",
                "--settings",
                '{"disableAllHooks":true}',
                "--disable-slash-commands",
                "--permission-mode",
                "dontAsk",
                "--no-session-persistence",
            ]
        else:
            env["CODEX_HOME"] = home
            if endpoint.base_url:
                private_write(Path(home) / "config.toml", _codex_config_toml(endpoint.base_url).encode())
            else:
                env["CODEX_API_KEY"] = _require_secret(secrets, "openai_api_key", "openai_api_key")
            args = [
                "exec",
                "--ephemeral",
                "--skip-git-repo-check",
                "--ignore-rules",
                "--json",
                "--sandbox",
                "read-only",
                "--disable",
                "shell_tool",
                "--disable",
                "view_image",
                "-c",
                'web_search="disabled"',
                *(["--model", model] if model else []),
                *(["-c", f'model_reasoning_effort="{effort}"'] if effort else []),
                "--output-schema",
                str(schema),
                "-",
            ]
        result = subprocess.run(
            [str(binary), *args],
            input=packet,
            text=True,
            capture_output=True,
            cwd=home,
            env=env,
            timeout=480,
            check=False,
        )
        return terminal_result(adapter, result)


def install(adapter, area, files):
    """Install one adapter's CLI from its committed lockfile in its own directory, and return its program."""
    tools = area / f"{adapter}-cli"
    tools.mkdir(mode=0o700)
    for name, content in files.items():
        (tools / name).write_bytes(content)
    # No package runs code while it is installed.
    subprocess.run(
        ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=tools,
        env=process_environment(os.environ) | {"HOME": str(tools)},
        # npm makes an inherited standard input non-blocking for everything that shares it.
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=120,
        capture_output=True,
    )
    modules = tools / "node_modules"
    if adapter == "codex":
        return modules / ".bin/codex"
    # Claude Code's own `bin` is a stub that its install script replaces with this binary. npm installs only
    # the platform package that fits the runner, and exits 0 when it could not.
    programs = list(modules.glob("@anthropic-ai/claude-code-*/claude"))
    require(len(programs) == 1, "the claude CLI has no single program for this runner")
    return programs[0]


def run_preferences(area, config, boot, entries, inherited, review_packet):
    attempts = []
    secrets = None
    packet = prompt(review_packet["phase"]) + "\nReview packet:\n" + encoded(review_packet).decode()
    binaries = {}
    try:
        # Read before any reviewer runs, so that none can change what a later one installs.
        locks = {
            adapter: {name: (CLI_LOCKS / adapter / name).read_bytes() for name in ("package.json", "package-lock.json")}
            for _, adapter, _, _ in entries
        }
        for entry, adapter, model, effort in entries:
            endpoint = config.reviewer_endpoint(adapter)
            if not endpoint.base_url:
                if secrets is None:
                    secrets = _load_reviewer_secrets(config, area, boot.config_age_key)
                keys = {"claude_oauth_token", "anthropic_api_key"} if adapter == "claude" else {"openai_api_key"}
                if inherited and keys.isdisjoint(secrets):
                    attempts.append(f"{entry} (unconfigured)")
                    continue
            # Each CLI unpacks to hundreds of megabytes: a fallback's is installed only when its turn comes.
            if adapter not in binaries:
                binaries[adapter] = install(adapter, area, locks[adapter])
            raw, reason = attempt(binaries[adapter], adapter, model, effort, endpoint, secrets or {}, area, packet)
            if reason:
                attempts.append(f"{entry} ({reason})")
                continue
            decision = adapter_result(adapter, "success", raw, review_packet)
            record = {"reviewer": entry, "attempts": attempts, "decision": decision}
            private_write(area / "decision.json", encoded(record))
            return
        raise Rejected("no reviewer available")
    except (Rejected, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        message = str(error) if isinstance(error, Rejected) else "reviewer execution failed"
        private_write(area / "failure.json", encoded({"failure": message, "attempts": attempts}))
        raise Rejected(message) from None
