"""Trusted model packet preparation, adapter execution, and validation for both gate jobs."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time

from . import redaction, sops
from .contracts import Rejected, encoded, require, sha256, source_path
from .git_state import private_write
from .job import context, output
from .opentofu import process_environment
from .review import adapter_result, decision_schema, effects_packet, prompt, review_document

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
    proposed_reviewer = approved_scope.get("reviewer")
    if proposed_reviewer is not None:
        config.resolve_reviewer(proposed_reviewer)
    adapter, model, endpoint = config.resolve_reviewer(approved_scope["effective_reviewer"])
    base_url = endpoint.base_url
    auth = endpoint.auth
    if base_url:
        require(auth == "none", "custom reviewer base_url requires keyless auth")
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
    # Line arrays keep file-reading agents from truncating each source body as one huge JSON line.
    readable = review_packet | {
        "sources": {name: body.splitlines(keepends=True) for name, body in review_packet["sources"].items()}
    }
    model_file = area / "review-input.json"
    model_file.write_text(json.dumps(readable, indent=2), encoding="utf-8")
    model_file.chmod(0o600)
    schema = decision_schema(review_packet["phase"])
    schema_file = area / "decision-schema.json"
    schema_file.write_text(json.dumps(schema), encoding="utf-8")
    schema_file.chmod(0o600)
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
    output("area", str(area))
    output("packet_sha256", sha256(packet_data))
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
            oauth = secrets.get("claude_oauth_token")
            api_key = secrets.get("anthropic_api_key")
            require(
                bool(oauth) ^ bool(api_key),
                "config/reviewer.sops.json must set exactly one of claude_oauth_token or anthropic_api_key",
            )
            output("claude_home", env.get("HOME", ""))
            output("claude_config_dir", "")
            if oauth:
                output("claude_oauth_token", _require_secret(secrets, "claude_oauth_token", "claude_oauth_token"))
                output("anthropic_api_key", "")
            else:
                output("claude_oauth_token", "")
                output("anthropic_api_key", _require_secret(secrets, "anthropic_api_key", "anthropic_api_key"))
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
    output("decision", decision["decision"])
    if review_packet["phase"] == "source":
        output("binding", review_packet["binding"])
    else:
        # Apply runs only the saved plan with this digest, of this source.
        output("plan_sha256", review_packet["preview"]["plan_sha256"])
        output("source_sha", review_packet["identity"]["source_sha"])
