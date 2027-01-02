"""Tenant configuration loaded from `<state-repo>` protected `main` branch under `config/`."""

from dataclasses import dataclass, field
import ipaddress
import json
import re
from typing import NamedTuple
from urllib.parse import urlsplit

from . import redaction, sops
from .contracts import require, unique_object
from .issued import LOGINS
from .runtime import AGE_RECIPIENT_PATTERN, require_classic_recipients, valid_repository
from .signed_scope import MODEL_PATTERN, REVIEWER_ADAPTERS, parse_reviewers, parse_signers

DEFAULT_WORKFLOW_REPOSITORY = "chispa-sideral/infra-workflows"
SHARED_REVIEWERS = ("claude/claude-sonnet-5-6:medium", "codex/gpt-6.3-astra:medium")
REVIEWER_AUTH_MODES = {"none"}
OPTIONAL_GITHUB_PROVIDER_PERMISSIONS = frozenset({"actions", "pages"})
SETTINGS_FIELDS = {
    "recovery_recipient",
    "workflow_repository",
    "reviewer",
    "tailscale",
    "github_provider",
    "request_ip",
    "issued_logins",
}
# The shortest prefix by IP version: a wider block is no tenant's own egress. The broker holds the same rule.
REQUEST_IP_PREFIX = {4: 16, 6: 32}


def reviewer_pair(entry):
    return tuple(entry.rsplit(":", 1)[0].split("/", 1))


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


def parse_github_provider(data):
    require(
        isinstance(data, dict) and set(data) <= {"permissions"},
        "invalid github_provider fields in config/settings.json",
    )
    raw_permissions = data.get("permissions", [])
    require(isinstance(raw_permissions, list), "invalid github_provider.permissions in config/settings.json")
    permissions = []
    seen = set()
    for entry in raw_permissions:
        require(
            isinstance(entry, str) and entry in OPTIONAL_GITHUB_PROVIDER_PERMISSIONS,
            "unsupported github_provider permission in config/settings.json",
        )
        require(entry not in seen, "duplicate github_provider permission in config/settings.json")
        seen.add(entry)
        permissions.append(entry)
    return tuple(permissions)


def valid_address(value):
    """A public CIDR block in its one canonical spelling, host addresses included."""
    try:
        network = ipaddress.ip_network(value) if isinstance(value, str) else None
    except ValueError:
        return False
    return (
        network is not None
        and str(network) == value
        and network.prefixlen >= REQUEST_IP_PREFIX[network.version]
        and network.is_global
        and not network.is_multicast
    )


def check_request_ip(addresses):
    """Validate the CIDRs the tenant's jobs come from. The broker reads them; the workflow only checks them."""
    require(
        isinstance(addresses, list)
        and 1 <= len(addresses) <= 32
        and all(valid_address(address) for address in addresses)
        and len(addresses) == len(set(addresses)),
        "invalid request_ip in config/settings.json; list distinct public CIDR blocks, "
        "IPv4 of /16 or longer and IPv6 of /32 or longer, such as ADDRESS/32",
    )


def parse_issued_logins(data):
    """The providers by phase whose login the broker issues for this tenant, in place of the shared one."""
    require(
        isinstance(data, dict) and data.keys() <= {"preview", "apply"},
        "invalid issued_logins in config/settings.json; list providers under preview and apply",
    )
    for providers in data.values():
        require(
            isinstance(providers, list)
            and all(isinstance(provider, str) and provider in LOGINS for provider in providers)
            and len(providers) == len(set(providers)),
            "invalid issued_logins in config/settings.json; list distinct providers among " + ", ".join(sorted(LOGINS)),
        )
    return {phase: tuple(providers) for phase, providers in data.items()}


@dataclass(frozen=True)
class ReviewerAdapterConfig:
    base_url: str = ""
    auth: str = ""


class ParsedSettings(NamedTuple):
    workflow_repository: str
    recovery_recipient: str | None
    reviewer_adapter: str
    reviewer_model: str
    reviewer_base_url: str
    reviewer_auth: str
    reviewer_allowed: tuple[tuple[str, str], ...]
    reviewer_adapters: dict[str, ReviewerAdapterConfig]
    reviewer_defaults: tuple[str, ...]
    inherited_reviewers: bool
    github_provider_permissions: tuple[str, ...]
    issued_logins: dict[str, tuple[str, ...]]
    tailscale: TailscaleConfig | None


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
    reviewer_allowed: tuple[tuple[str, str], ...] = ()
    reviewer_adapters: dict[str, ReviewerAdapterConfig] = field(default_factory=dict)
    reviewer_defaults: tuple[str, ...] = ()
    inherited_reviewers: bool = False
    issued_logins: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def preferences(self, requested):
        if isinstance(requested, list):
            entries = parse_reviewers(requested)
        elif requested is None and (self.reviewer_defaults or self.inherited_reviewers):
            require(self.reviewer_defaults, "no authorized shared reviewer")
            entries = self.reviewer_defaults
        else:
            self.resolve_reviewer(requested)
            return ()
        for entry in entries:
            adapter, model = reviewer_pair(entry)
            self.resolve_reviewer({"adapter": adapter, "model": model})
        return tuple(entries)

    def reviewer_endpoint(self, adapter):
        require(isinstance(adapter, str) and adapter in REVIEWER_ADAPTERS, "unsupported reviewer adapter")
        if adapter in self.reviewer_adapters:
            endpoint = self.reviewer_adapters[adapter]
        elif adapter == self.reviewer_adapter:
            endpoint = ReviewerAdapterConfig(base_url=self.reviewer_base_url, auth=self.reviewer_auth)
        else:
            endpoint = ReviewerAdapterConfig()
        if endpoint.base_url:
            require(endpoint.auth == "none", "custom reviewer base_url requires keyless auth")
        else:
            require(not endpoint.auth, "reviewer auth 'none' requires base_url")
        return endpoint

    def resolve_reviewer(self, requested):
        if requested is None:
            adapter, model = self.reviewer_adapter, self.reviewer_model
        else:
            require(
                isinstance(requested, dict) and set(requested) == {"adapter", "model"},
                "invalid scope reviewer",
            )
            adapter, model = requested["adapter"], requested["model"]
            require(isinstance(adapter, str) and adapter in REVIEWER_ADAPTERS, "unsupported reviewer adapter")
            require(isinstance(model, str) and bool(MODEL_PATTERN.fullmatch(model)), "invalid reviewer model")
            pair = (adapter, model)
            require(
                pair == (self.reviewer_adapter, self.reviewer_model)
                or pair in self.reviewer_allowed
                or any(pair == reviewer_pair(e) for e in self.reviewer_defaults),
                "requested reviewer is not authorized by tenant settings",
            )
        return adapter, model, self.reviewer_endpoint(adapter)

    def decrypt_json(self, filename, executable, config_age_key):
        raw = self.files.get(filename)
        if raw is None:
            return None
        decrypted = sops.decrypt_json(executable, raw, config_age_key)
        redaction.protect_tree(decrypted)
        return decrypted

    def provider_payload(self, phase, executable, config_age_key):
        require(phase in {"preview", "apply"}, "invalid provider phase")
        data = self.decrypt_json(f"providers-{phase}.sops.json", executable, config_age_key)
        if data is None:
            return b"{}"
        require(isinstance(data, dict), f"invalid providers-{phase}.sops.json")
        return json.dumps(data).encode()


def _parse_reviewer_endpoint(data, label):
    base_url = ""
    if "base_url" in data:
        raw_base_url = data["base_url"]
        require(valid_base_url(raw_base_url), f"invalid {label} base_url in config/settings.json")
        base_url = raw_base_url.rstrip("/")
    auth = ""
    if "auth" in data:
        raw_auth = data["auth"]
        require(
            isinstance(raw_auth, str) and raw_auth in REVIEWER_AUTH_MODES,
            f"invalid {label} auth in config/settings.json",
        )
        auth = raw_auth
    if base_url:
        require(
            auth == "none",
            f"{label} base_url requires explicit auth 'none' in config/settings.json",
        )
    else:
        require(not auth, f"{label} auth 'none' requires base_url in config/settings.json")
    return ReviewerAdapterConfig(base_url=base_url, auth=auth)


def _parse_reviewer_allowed(raw_allowed):
    require(
        isinstance(raw_allowed, list) and len(raw_allowed) <= 32,
        "invalid reviewer.allowed in config/settings.json",
    )
    pairs = []
    seen = set()
    for entry in raw_allowed:
        require(
            isinstance(entry, dict) and set(entry) == {"adapter", "model"},
            "invalid reviewer.allowed entry in config/settings.json",
        )
        adapter = entry["adapter"]
        model = entry["model"]
        require(
            isinstance(adapter, str) and adapter in REVIEWER_ADAPTERS,
            "unsupported reviewer.allowed adapter in config/settings.json",
        )
        require(
            isinstance(model, str) and bool(MODEL_PATTERN.fullmatch(model)),
            "invalid reviewer.allowed model in config/settings.json",
        )
        pair = (adapter, model)
        require(pair not in seen, "duplicate reviewer.allowed entry in config/settings.json")
        seen.add(pair)
        pairs.append(pair)
    return tuple(pairs)


def _parse_reviewer_adapters(raw_adapters):
    require(
        isinstance(raw_adapters, dict) and set(raw_adapters) <= REVIEWER_ADAPTERS,
        "invalid reviewer.adapters in config/settings.json",
    )
    configs = {}
    for name, entry in raw_adapters.items():
        require(
            isinstance(entry, dict) and set(entry) <= {"base_url", "auth"},
            f"invalid reviewer.adapters.{name} in config/settings.json",
        )
        configs[name] = _parse_reviewer_endpoint(entry, f"reviewer.adapters.{name}")
    return configs


def parse_settings(raw):
    if raw is None:
        raw = b"{}"
    try:
        # As the broker reads the same file: otherwise the two could differ on what a tenant opted in to.
        data = json.loads(raw, object_pairs_hook=unique_object)
    except ValueError:
        require(False, "config/settings.json must be valid JSON without repeated names")
    require(isinstance(data, dict) and set(data) <= SETTINGS_FIELDS, "invalid config/settings.json fields")
    workflow_repository = data.get("workflow_repository", DEFAULT_WORKFLOW_REPOSITORY)
    require(valid_repository(workflow_repository), "invalid workflow_repository in config/settings.json")
    recovery_recipient = data.get("recovery_recipient")
    if recovery_recipient is not None:
        require_classic_recipients([recovery_recipient])
        require(
            isinstance(recovery_recipient, str) and AGE_RECIPIENT_PATTERN.fullmatch(recovery_recipient),
            "invalid recovery_recipient in config/settings.json",
        )
    reviewer = data.get("reviewer", {})
    require(
        isinstance(reviewer, dict)
        and set(reviewer) <= {"adapter", "model", "base_url", "auth", "allowed", "adapters", "defaults"},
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
    top_level_endpoint = _parse_reviewer_endpoint(reviewer, "reviewer")
    allowed = _parse_reviewer_allowed(reviewer["allowed"]) if "allowed" in reviewer else ()
    legacy = bool({"adapter", "model", "base_url", "auth"} & reviewer.keys())
    defaults = ()
    if "defaults" in reviewer:
        require(not legacy, "reviewer.defaults conflicts with single reviewer settings")
        defaults = tuple(parse_reviewers(reviewer["defaults"]))
    elif not legacy:
        defaults = tuple(e for e in SHARED_REVIEWERS if "allowed" not in reviewer or reviewer_pair(e) in allowed)
    adapters = _parse_reviewer_adapters(reviewer["adapters"]) if "adapters" in reviewer else {}
    if ("base_url" in reviewer or "auth" in reviewer) and adapter in adapters:
        require(
            False,
            f"cannot configure both reviewer.base_url/auth and reviewer.adapters.{adapter} in config/settings.json",
        )
    if adapter not in adapters and (top_level_endpoint.base_url or top_level_endpoint.auth):
        adapters[adapter] = top_level_endpoint
    default_endpoint = adapters.get(adapter, ReviewerAdapterConfig())
    github_provider_permissions = parse_github_provider(data["github_provider"]) if "github_provider" in data else ()
    tailscale = parse_tailscale(data["tailscale"]) if "tailscale" in data else None
    if "request_ip" in data:
        check_request_ip(data["request_ip"])
    return ParsedSettings(
        workflow_repository=workflow_repository,
        recovery_recipient=recovery_recipient,
        reviewer_adapter=adapter,
        reviewer_model=model,
        reviewer_base_url=default_endpoint.base_url,
        reviewer_auth=default_endpoint.auth,
        reviewer_allowed=allowed,
        reviewer_adapters=adapters,
        github_provider_permissions=github_provider_permissions,
        tailscale=tailscale,
        reviewer_defaults=defaults,
        inherited_reviewers=not legacy and "defaults" not in reviewer,
        issued_logins=parse_issued_logins(data.get("issued_logins", {})),
    )


def load_config(store, commit=""):
    """Load and validate tenant config from `<state-repo>` `main` branch."""
    selected_commit, files = store.read_config(commit)
    require("allowed_signers" in files, "config/allowed_signers missing in state repository")
    allowed_signers = parse_signers(files["allowed_signers"])
    parsed = parse_settings(files.get("settings.json"))
    authorized_adapters = {adapter for adapter, _ in parsed.reviewer_allowed}
    if not parsed.reviewer_defaults and not parsed.inherited_reviewers:
        authorized_adapters.add(parsed.reviewer_adapter)
    authorized_adapters.update(reviewer_pair(e)[0] for e in parsed.reviewer_defaults)
    if all(parsed.reviewer_adapters.get(name, ReviewerAdapterConfig()).auth == "none" for name in authorized_adapters):
        files = {name: blob for name, blob in files.items() if name != "reviewer.sops.json"}
    return TenantConfig(
        state_repository=store.state_repository,
        config_commit=selected_commit,
        allowed_signers=allowed_signers,
        workflow_repository=parsed.workflow_repository,
        recovery_recipient=parsed.recovery_recipient,
        reviewer_adapter=parsed.reviewer_adapter,
        reviewer_model=parsed.reviewer_model,
        files=files,
        tailscale=parsed.tailscale,
        reviewer_base_url=parsed.reviewer_base_url,
        reviewer_auth=parsed.reviewer_auth,
        reviewer_allowed=parsed.reviewer_allowed,
        reviewer_adapters=parsed.reviewer_adapters,
        reviewer_defaults=parsed.reviewer_defaults,
        inherited_reviewers=parsed.inherited_reviewers,
        issued_logins=parsed.issued_logins,
    )
