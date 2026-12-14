"""Trusted model packet preparation, adapter execution, and validation for both gate jobs."""

import json
import os
from pathlib import Path
import shlex
import urllib.error
import urllib.request

from . import redaction, sops
from .contracts import Rejected, encoded, require, sha256, source_path
from .github import HTTPFailure, NoRedirect
from .job import context, output
from .review import adapter_result, decision_schema, effects_packet, prompt, review_document

GITHUB_MODELS_URL = "https://models.github.ai/inference/chat/completions"
GITHUB_MODELS_INPUT_LIMIT = 400000
GITHUB_MODELS_RESPONSE_LIMIT = 65536
GITHUB_MODELS_MAX_TOKENS = 4096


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

    adapter = config.reviewer_adapter
    model = config.reviewer_model
    output("adapter", adapter)
    output("model", model)
    output("area", str(area))
    output("packet_sha256", sha256(packet_data))
    output("prompt_file", str(prompt_file))
    output("schema_file", str(schema_file))

    if adapter == "claude":
        secrets = _load_reviewer_secrets(config, area, boot.state_age_key)
        oauth = secrets.get("claude_oauth_token")
        api_key = secrets.get("anthropic_api_key")
        require(
            bool(oauth) ^ bool(api_key),
            "config/reviewer.sops.json must set exactly one of claude_oauth_token or anthropic_api_key",
        )
        if oauth:
            output("claude_oauth_token", _require_secret(secrets, "claude_oauth_token", "claude_oauth_token"))
            output("anthropic_api_key", "")
        else:
            output("claude_oauth_token", "")
            output("anthropic_api_key", _require_secret(secrets, "anthropic_api_key", "anthropic_api_key"))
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
        secrets = _load_reviewer_secrets(config, area, boot.state_age_key)
        output("openai_api_key", _require_secret(secrets, "openai_api_key", "openai_api_key"))
    elif adapter == "github-models":
        pass
    else:
        require(False, "unsupported reviewer adapter")


def call_github_models(phase, packet_data, model, token, *, url=GITHUB_MODELS_URL):
    """Send trusted phase prompt + compact packet to GitHub Models and return raw structured JSON text."""
    require(isinstance(token, str) and bool(token.strip()), "GitHub token with models: read is required")
    require(isinstance(model, str) and bool(model.strip()), "github-models model is required")
    system_prompt = prompt(phase)
    require(
        len(system_prompt.encode("utf-8")) + len(packet_data) <= GITHUB_MODELS_INPUT_LIMIT,
        "review input exceeds github-models budget; escalation required",
    )
    schema = decision_schema(phase)
    payload = {
        "model": model,
        "max_tokens": GITHUB_MODELS_MAX_TOKENS,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": packet_data.decode("utf-8")},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "infra_review_decision",
                "strict": True,
                "schema": schema,
            },
        },
    }
    request = urllib.request.Request(
        url,
        data=json.dumps(payload, allow_nan=False).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": "Bearer " + token.strip(),
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "infra-workflows/1.0",
        },
    )
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=180) as response:
            raw = response.read(GITHUB_MODELS_RESPONSE_LIMIT + 1)
    except urllib.error.HTTPError as error:
        error.close()
        raise HTTPFailure(error.code) from None
    except (OSError, TimeoutError):
        raise RuntimeError("github-models request failed; no private diagnostics disclosed") from None
    require(len(raw) <= GITHUB_MODELS_RESPONSE_LIMIT, "github-models response exceeds limit")
    try:
        body = json.loads(raw)
    except ValueError:
        raise Rejected("github-models response is not valid JSON") from None
    choices = body.get("choices")
    require(
        isinstance(choices, list) and len(choices) == 1 and isinstance(choices[0], dict),
        "github-models response missing single choice",
    )
    choice = choices[0]
    require(choice.get("finish_reason") == "stop", "github-models response did not finish cleanly")
    message = choice.get("message")
    require(isinstance(message, dict) and not message.get("refusal"), "github-models refused the review")
    content = message.get("content")
    require(isinstance(content, str) and bool(content.strip()), "github-models returned empty content")
    return content


def run_github_models():
    env = os.environ
    root = Path(env["RUNNER_TEMP"])
    area = source_path(root, Path(env["INFRA_REVIEW_AREA"]).name, directory=True)
    packet_data = source_path(area, "review-packet.json").read_bytes()
    require(sha256(packet_data) == env["INFRA_REVIEW_PACKET_SHA256"], "prepared review packet changed")
    content = call_github_models(env["INFRA_REVIEW_PHASE"], packet_data, env["INFRA_REVIEW_MODEL"], env["GH_TOKEN"])
    out_file = area / "model-output.json"
    out_file.write_text(content, encoding="utf-8")
    out_file.chmod(0o600)
    output("conclusion", "success")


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
    require(adapter in {"claude", "github-models", "codex"}, "unsupported reviewer adapter")
    if adapter == "claude":
        conclusion = env.get("INFRA_CLAUDE_CONCLUSION")
        raw_output = env.get("INFRA_CLAUDE_OUTPUT")
        session_id = env.get("INFRA_CLAUDE_SESSION")
    elif adapter == "github-models":
        conclusion = env.get("INFRA_GITHUB_MODELS_CONCLUSION")
        out_path = area / "model-output.json"
        raw_output = out_path.read_text(encoding="utf-8") if out_path.is_file() else None
        session_id = None
    else:
        conclusion = env.get("INFRA_CODEX_CONCLUSION")
        raw_output = env.get("INFRA_CODEX_OUTPUT")
        session_id = None
    try:
        decision = adapter_result(adapter, conclusion, raw_output, review_packet)
    except Rejected as error:
        # Validator messages contain no model text or credentials. Preserve the
        # reason for the reporter even when no decision can be admitted.
        (area / "failure.json").write_bytes(encoded({"failure": str(error)}))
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
