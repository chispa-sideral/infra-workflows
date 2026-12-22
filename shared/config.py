"""Tenant configuration loaded from `<state-repo>` protected `main` branch under `config/`."""

from dataclasses import dataclass
import ipaddress
import json
import re
from urllib.parse import urlsplit

from . import redaction, sops
from .contracts import require
from .runtime import AGE_RECIPIENT_PATTERN, valid_repository
from .signed_scope import parse_signers

DEFAULT_WORKFLOW_REPOSITORY = "chispa-sideral/infra-workflows"
REVIEWER_ADAPTERS = {"claude", "codex"}
REVIEWER_AUTH_MODES = {"none"}
SETTINGS_FIELDS = {"recovery_recipient", "workflow_repository", "reviewer", "tailscale"}
MODEL_PATTERN = re.compile(r"[A-Za-z0-9._:/-]{1,128}")


def valid_base_url(value):
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= 2048
        or not value.isprintable()
        or re.search(r"\s", value)
        or '"' in value
        or "\\" in value
    ):
        return False
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        return False
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        return False
    return True


@dataclass(frozen=True)
class TailscaleConfig:
    oauth_client_id: str
    tags: tuple[str, ...]
    audience: str
    exit_node: str | None


def valid_exit_node(value):
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        hostname = value.removesuffix(".")
        return (
            0 < len(hostname) <= 253
            and not re.fullmatch(r"[0-9.]+", hostname)
            and all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label) for label in hostname.split(".")
            )
        )
    return address in ipaddress.ip_network("100.64.0.0/10") or address in ipaddress.ip_network("fd7a:115c:a1e0::/48")


def parse_tailscale(data):
    require(
        isinstance(data, dict) and set(data) <= {"oauth_client_id", "tags", "audience", "exit_node"},
        "invalid tailscale fields in config/settings.json",
    )
    client_id = data.get("oauth_client_id")
    require(
        isinstance(client_id, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", client_id),
        "invalid tailscale.oauth_client_id",
    )
    tags = data.get("tags")
    require(
        isinstance(tags, list)
        and tags
        and all(isinstance(tag, str) and re.fullmatch(r"tag:[a-zA-Z][a-zA-Z0-9-]*", tag) for tag in tags),
        "invalid tailscale.tags",
    )
    audience = data.get("audience", f"api.tailscale.com/{client_id}")
    require(
        isinstance(audience, str) and audience and audience.isprintable() and not re.search(r"\s", audience),
        "invalid tailscale.audience",
    )
    require("exit_node" not in data or valid_exit_node(data["exit_node"]), "invalid tailscale.exit_node")
    return TailscaleConfig(client_id, tuple(tags), audience, data.get("exit_node"))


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
    tailscale: TailscaleConfig | None = None
    reviewer_base_url: str = ""
    reviewer_auth: str = ""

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
        return DEFAULT_WORKFLOW_REPOSITORY, None, "claude", "", "", "", None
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
        isinstance(reviewer, dict) and set(reviewer) <= {"adapter", "model", "base_url", "auth"},
        "invalid reviewer in config/settings.json",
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
    base_url = ""
    if "base_url" in reviewer:
        raw_base_url = reviewer["base_url"]
        require(valid_base_url(raw_base_url), "invalid reviewer base_url in config/settings.json")
        base_url = raw_base_url.rstrip("/")
    auth = ""
    if "auth" in reviewer:
        raw_auth = reviewer["auth"]
        require(
            isinstance(raw_auth, str) and raw_auth in REVIEWER_AUTH_MODES,
            "invalid reviewer auth in config/settings.json",
        )
        auth = raw_auth
    if base_url:
        require(
            auth == "none",
            "reviewer base_url requires explicit auth 'none' in config/settings.json",
        )
    else:
        require(not auth, "reviewer auth 'none' requires base_url in config/settings.json")
    tailscale = parse_tailscale(data["tailscale"]) if "tailscale" in data else None
    return workflow_repository, recovery_recipient, adapter, model, base_url, auth, tailscale


def load_config(store, commit=""):
    """Load and validate tenant config from `<state-repo>` `main` branch."""
    selected_commit, files = store.read_config(commit)
    require("allowed_signers" in files, "config/allowed_signers missing in state repository")
    allowed_signers = parse_signers(files["allowed_signers"])
    workflow_repository, recovery_recipient, adapter, model, base_url, auth, tailscale = parse_settings(
        files.get("settings.json")
    )
    if auth == "none":
        files = {name: blob for name, blob in files.items() if name != "reviewer.sops.json"}
    return TenantConfig(
        state_repository=store.state_repository,
        config_commit=selected_commit,
        allowed_signers=allowed_signers,
        workflow_repository=workflow_repository,
        recovery_recipient=recovery_recipient,
        reviewer_adapter=adapter,
        reviewer_model=model,
        files=files,
        tailscale=tailscale,
        reviewer_base_url=base_url,
        reviewer_auth=auth,
    )
