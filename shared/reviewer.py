"""Trusted model packet preparation, adapter execution, and validation for both gate jobs."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time

from . import redaction, sops
from .config import reviewer_pair
from .contracts import Rejected, encoded, require, sha256, source_path
from .git_state import private_write
from .job import context, output
from .opentofu import process_environment
from .review import adapter_result, decision_schema, effects_packet, prompt, review_document, validate

CLAUDE_KEYLESS_PLACEHOLDER = "keyless"
CODEX_CUSTOM_PROVIDER = "infra_custom"
CODEX_OUTPUT_NAME = "codex-output.txt"
CODEX_RETRY_DELAYS = (2, 4)
CODEX_TRANSIENT_ERROR = re.compile(
    r"^ERROR:.*(?:error sending request|connection refused|connection reset|failed to connect|"
    r"dns error|network is unreachable|unexpected eof|tls handshake|broken pipe)",
    re.IGNORECASE | re.MULTILINE,
)


def _record_failure(area, message):
    (area / "failure.json").write_bytes(encoded({"failure": message}))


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


def _load_reviewer_secrets(config, area, state_age_key):
    if "reviewer.sops.json" not in config.files:
        return {}
    executable = sops.binary(area / "tools")
    data = config.decrypt_json("reviewer.sops.json", executable, state_age_key)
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


def prepare_review():
    env = os.environ
    phase = env["INFRA_REVIEW_PHASE"]
    require(phase in {"source", "effects"}, "invalid security review phase")
    env, review_packet, area, authorization, boot, config = context(require_config_pin=(phase == "effects"))
    approved_scope = review_packet.get("approved_scope")
    require(
        isinstance(approved_scope, dict) and "effective_reviewer" in approved_scope,
        "approved scope effective reviewer missing",
    )
    requested = approved_scope["effective_reviewer"]
    proposed = approved_scope.get("reviewer")
    if proposed != requested:
        config.preferences(proposed)
    preferences = config.preferences(requested)
    if phase == "effects":
        review = preview_review(env["INFRA_REVIEW_FILE"], env["INFRA_REVIEW_SHA256"])
        review_packet = effects_packet(review_packet, review, env["INFRA_PLAN_SHA256"])
    else:
        output("authorization", authorization)
        output("config_commit", config.config_commit)
        output("has_tailscale", "true" if config.tailscale else "false")
    packet_data = encoded(review_packet)
    review_file = area / "review-packet.json"
    review_file.write_bytes(packet_data)
    review_file.chmod(0o600)
    output("area", str(area))
    output("packet_sha256", sha256(packet_data))
    schema = decision_schema(phase)
    schema_file = area / "decision-schema.json"
    schema_file.write_text(json.dumps(schema), encoding="utf-8")
    schema_file.chmod(0o600)
    if preferences:
        output("adapter", "ordered")
        run_preferences(
            area, config, boot, preferences, requested is None and config.inherited_reviewers, review_packet
        )
        return
    adapter, model, endpoint = config.resolve_reviewer(requested)
    base_url = endpoint.base_url
    # Line arrays keep file-reading agents from truncating each source body as one huge JSON line.
    readable = review_packet | {
        "sources": {name: body.splitlines(keepends=True) for name, body in review_packet["sources"].items()}
    }
    model_file = area / "review-input.json"
    model_file.write_text(json.dumps(readable, indent=2), encoding="utf-8")
    model_file.chmod(0o600)
    agent_prompt = (
        prompt(env["INFRA_REVIEW_PHASE"]).replace("\n", " ")
        + " Read the complete review packet at "
        + str(model_file)
        + ". Source bodies are arrays of exact lines. Read in chunks until all relevant code is assessed"
        + ". Return only the structured decision. Do not post comments or change files."
    )
    prompt_file = area / "prompt.txt"
    prompt_file.write_text(agent_prompt, encoding="utf-8")
    prompt_file.chmod(0o600)

    output("adapter", adapter)
    output("model", model)
    output("prompt_file", str(prompt_file))
    output("schema_file", str(schema_file))

    if adapter == "claude":
        if base_url:
            claude_home = area / "claude-home"
            claude_home.mkdir(mode=0o700, exist_ok=True)
            output("claude_home", str(claude_home))
            output("claude_config_dir", str(claude_home / ".claude"))
            output("claude_oauth_token", "")
            output("anthropic_api_key", CLAUDE_KEYLESS_PLACEHOLDER)
            output("anthropic_base_url", base_url)
        else:
            secrets = _load_reviewer_secrets(config, area, boot.state_age_key)
            key, token = _claude_credential(secrets)
            output("claude_home", env.get("HOME", ""))
            output("claude_config_dir", "")
            output("claude_oauth_token", token if key == "CLAUDE_CODE_OAUTH_TOKEN" else "")
            output("anthropic_api_key", token if key == "ANTHROPIC_API_KEY" else "")
            output("anthropic_base_url", "")
        args = [
            "--tools",
            "Read",
            "--allowedTools",
            "Read(/" + str(model_file) + ")",
            "--json-schema",
            json.dumps(schema),
            "--setting-sources",
            "user",
            "--strict-mcp-config",
            "--permission-mode",
            "dontAsk",
            "--no-session-persistence",
        ]
        if model:
            args += ["--model", model]
        output("prompt", agent_prompt)
        output("claude_args", shlex.join(args))
    elif adapter == "codex":
        if base_url:
            codex_home = area / "codex-home"
            codex_home.mkdir(mode=0o700, exist_ok=True)
            private_write(codex_home / "config.toml", _codex_config_toml(base_url).encode("utf-8"))
            output("openai_api_key", "")
            output("codex_custom", "true")
        else:
            secrets = _load_reviewer_secrets(config, area, boot.state_age_key)
            output("openai_api_key", _require_secret(secrets, "openai_api_key", "openai_api_key"))
            output("codex_custom", "")
    else:
        require(False, "unsupported reviewer adapter")


def run_codex():
    env = os.environ
    root = Path(env["RUNNER_TEMP"])
    area = source_path(root, Path(env["INFRA_REVIEW_AREA"]).name, directory=True)
    codex_home = source_path(area, "codex-home", directory=True)
    prompt_file = source_path(area, "prompt.txt")
    schema_file = source_path(area, "decision-schema.json")
    output_file = area / CODEX_OUTPUT_NAME
    model = env.get("INFRA_REVIEW_MODEL", "")
    workdir = env.get("GITHUB_WORKSPACE") or str(area)
    command = [
        "codex",
        "exec",
        "--skip-git-repo-check",
        "--ephemeral",
        "--cd",
        workdir,
        "--output-last-message",
        str(output_file),
        "--output-schema",
        str(schema_file),
    ]
    if model:
        command += ["--model", model]
    command += ["--sandbox", "read-only", "-"]
    prompt_text = prompt_file.read_text(encoding="utf-8")
    sub_env = process_environment(env) | {"CODEX_HOME": str(codex_home)}
    attempts = len(CODEX_RETRY_DELAYS) + 1
    for attempt in range(attempts):
        output_file.unlink(missing_ok=True)
        result = subprocess.run(
            command,
            input=prompt_text,
            text=True,
            capture_output=True,
            env=sub_env,
            check=False,
        )
        has_output = output_file.is_file() and not output_file.is_symlink() and output_file.stat().st_size > 0
        if result.returncode == 0:
            if not has_output:
                message = "codex review produced no decision output"
                _record_failure(area, message)
                raise Rejected(message)
            output_file.chmod(0o600)
            return
        transient = not has_output and bool(CODEX_TRANSIENT_ERROR.search(result.stderr or ""))
        if transient and attempt < len(CODEX_RETRY_DELAYS):
            time.sleep(CODEX_RETRY_DELAYS[attempt])
            continue
        output_file.unlink(missing_ok=True)
        message = "codex review did not complete"
        _record_failure(area, message)
        raise Rejected(message)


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
    adapter = env.get("INFRA_REVIEW_ADAPTER", "")
    if adapter == "ordered":
        record = json.loads(source_path(area, "decision.json").read_bytes())
        validate(record["decision"], review_packet)
        publish_decision(record["decision"], review_packet)
        return
    model = env.get("INFRA_REVIEW_MODEL", "")
    require(adapter in {"claude", "codex"}, "unsupported reviewer adapter")
    custom_codex = adapter == "codex" and env.get("INFRA_CODEX_CUSTOM") == "true"
    if adapter == "claude":
        conclusion = env.get("INFRA_CLAUDE_CONCLUSION")
        raw_output = env.get("INFRA_CLAUDE_OUTPUT")
        session_id = env.get("INFRA_CLAUDE_SESSION")
    else:
        conclusion = env.get("INFRA_CODEX_CONCLUSION")
        raw_output = None if custom_codex else env.get("INFRA_CODEX_OUTPUT")
        session_id = None
    try:
        if custom_codex and conclusion == "success":
            output_path = source_path(area, CODEX_OUTPUT_NAME)
            with output_path.open("rb") as stream:
                data = stream.read(16385)
            require(len(data) <= 16384, "codex structured output missing or oversized")
            try:
                raw_output = data.decode("utf-8")
            except UnicodeDecodeError:
                raise Rejected("codex did not return a structured decision") from None
        decision = adapter_result(adapter, conclusion, raw_output, review_packet)
    except Rejected as error:
        # Validator messages contain no model text or credentials. Preserve the
        # reason for the reporter even when no decision can be admitted.
        _record_failure(area, str(error))
        raise
    reviewer_label = f"{adapter}:{model}" if model else adapter
    record = {"decision": decision, "reviewer": reviewer_label, "session_id": session_id}
    (area / "decision.json").write_bytes(encoded(record))
    publish_decision(decision, review_packet)


def publish_decision(decision, review_packet):
    output("decision", decision["decision"])
    if review_packet["phase"] == "source":
        output("binding", review_packet["binding"])
    else:
        # Apply runs only the saved plan with this digest, of this source.
        output("plan_sha256", review_packet["preview"]["plan_sha256"])
        output("source_sha", review_packet["identity"]["source_sha"])


def terminal_result(adapter, result):
    """Only the CLI's terminal error envelope can authorize another attempt."""
    status = None
    if adapter == "claude":
        event = json.loads(result.stdout)
        require(isinstance(event, dict) and event.get("type") == "result", "invalid Claude result")
        if result.returncode == 0 and event.get("is_error") is False and not event.get("api_error_status"):
            return json.dumps(event.get("structured_output")), None
        if result.returncode == 1 and event.get("is_error") is True and "structured_output" not in event:
            status = event.get("api_error_status")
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
            message = terminal["error"]["message"]
            match = re.match(r"(?:exceeded retry limit, last status: |unexpected status )(\d{3})\b", message)
            if match:
                status = int(match[1])
    if status == 429:
        return None, "rate limited"
    if status in (502, 503, 504, 529):
        return None, "provider unavailable"
    raise Rejected(f"{adapter} review did not complete")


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
                "--model",
                model,
                "--effort",
                effort,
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
                "--model",
                model,
                "-c",
                f'model_reasoning_effort="{effort}"',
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


def run_preferences(area, config, boot, preferences, inherited, review_packet):
    attempts = []
    secrets = None
    packet = prompt(review_packet["phase"]) + "\nReview packet:\n" + encoded(review_packet).decode()
    tools = area / "review-cli"
    try:
        tools.mkdir(mode=0o700)
        manifest = Path(__file__).resolve().parents[1] / "jobs/review-gate/package.json"
        (tools / "package.json").write_bytes(manifest.read_bytes())
        subprocess.run(
            ["npm", "install", "--no-audit", "--no-fund"],
            cwd=tools,
            env=process_environment(os.environ) | {"HOME": str(tools)},
            check=True,
            timeout=120,
            capture_output=True,
        )
        for entry in preferences:
            adapter, model = reviewer_pair(entry)
            effort = entry.rsplit(":", 1)[1]
            endpoint = config.reviewer_endpoint(adapter)
            if not endpoint.base_url:
                if secrets is None:
                    secrets = _load_reviewer_secrets(config, area, boot.state_age_key)
                keys = {"claude_oauth_token", "anthropic_api_key"} if adapter == "claude" else {"openai_api_key"}
                if inherited and keys.isdisjoint(secrets):
                    attempts.append(f"{entry} (unconfigured)")
                    continue
            binary = tools / "node_modules/.bin" / adapter
            raw, reason = attempt(binary, adapter, model, effort, endpoint, secrets or {}, area, packet)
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
