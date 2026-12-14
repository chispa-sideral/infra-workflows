"""Tenant configuration loaded from `<state-repo>` protected `main` branch under `config/`."""

from dataclasses import dataclass
import json
import re

from . import redaction, sops
from .contracts import require
from .runtime import AGE_RECIPIENT_PATTERN, valid_repository
from .signed_scope import parse_signers

DEFAULT_WORKFLOW_REPOSITORY = "chispa-sideral/infra-workflows"
REVIEWER_ADAPTERS = {"claude", "github-models", "codex"}
DEFAULT_GITHUB_MODELS_MODEL = "openai/gpt-4.1"
SETTINGS_FIELDS = {"recovery_recipient", "workflow_repository", "reviewer"}
MODEL_PATTERN = re.compile(r"[A-Za-z0-9._:/-]{1,128}")


@dataclass(frozen=True)
class TenantConfig:
    state_repository: str
    config_commit: str
    allowed_signers: bytes
    workflow_repository: str
    recovery_recipient: str | None
    reviewer_adapter: str
    reviewer_model: str
    files: dict[str, bytes]

    def decrypt_json(self, filename, executable, state_age_key):
        raw = self.files.get(filename)
        if raw is None:
            return None
        decrypted = sops.decrypt_json(executable, raw, state_age_key)
        redaction.protect_tree(decrypted)
        return decrypted

    def provider_payload(self, phase, executable, state_age_key):
        require(phase in {"preview", "apply"}, "invalid provider phase")
        data = self.decrypt_json(f"providers-{phase}.sops.json", executable, state_age_key)
        if data is None:
            return b"{}"
        require(isinstance(data, dict), f"invalid providers-{phase}.sops.json")
        return json.dumps(data).encode()


def parse_settings(raw):
    if raw is None:
        return DEFAULT_WORKFLOW_REPOSITORY, None, "claude", ""
    try:
        data = json.loads(raw)
    except ValueError:
        require(False, "config/settings.json must be valid JSON")
    require(isinstance(data, dict) and set(data) <= SETTINGS_FIELDS, "invalid config/settings.json fields")
    workflow_repository = data.get("workflow_repository", DEFAULT_WORKFLOW_REPOSITORY)
    require(valid_repository(workflow_repository), "invalid workflow_repository in config/settings.json")
    recovery_recipient = data.get("recovery_recipient")
    if recovery_recipient is not None:
        require(
            isinstance(recovery_recipient, str) and AGE_RECIPIENT_PATTERN.fullmatch(recovery_recipient),
            "invalid recovery_recipient in config/settings.json",
        )
    reviewer = data.get("reviewer", {"adapter": "claude"})
    require(
        isinstance(reviewer, dict) and set(reviewer) <= {"adapter", "model"}, "invalid reviewer in config/settings.json"
    )
    adapter = reviewer.get("adapter", "claude")
    require(
        isinstance(adapter, str) and adapter in REVIEWER_ADAPTERS,
        "unsupported reviewer adapter in config/settings.json",
    )
    model = reviewer.get("model", "")
    require(
        isinstance(model, str) and (not model or MODEL_PATTERN.fullmatch(model)),
        "invalid reviewer model in config/settings.json",
    )
    if adapter == "github-models" and not model:
        model = DEFAULT_GITHUB_MODELS_MODEL
    return workflow_repository, recovery_recipient, adapter, model


def load_config(store, commit=""):
    """Load and validate tenant config from `<state-repo>` `main` branch."""
    selected_commit, files = store.read_config(commit)
    require("allowed_signers" in files, "config/allowed_signers missing in state repository")
    allowed_signers = parse_signers(files["allowed_signers"])
    workflow_repository, recovery_recipient, adapter, model = parse_settings(files.get("settings.json"))
    return TenantConfig(
        state_repository=store.state_repository,
        config_commit=selected_commit,
        allowed_signers=allowed_signers,
        workflow_repository=workflow_repository,
        recovery_recipient=recovery_recipient,
        reviewer_adapter=adapter,
        reviewer_model=model,
        files=files,
    )
