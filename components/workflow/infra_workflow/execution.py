"""Shared operations, with scheduler-produced review bindings as explicit inputs."""

from functools import partial
import json
from pathlib import Path

from . import redaction, sops
from .contracts import require, source_path
from infra_workflow.opentofu import OpenTofu, process_environment, run_plan_key
from .git_state import GitState, Snapshot, private_write
from .review import packet
from .providers import login, token_environment
from .signed_scope import authorize


def prepare(consumer, env, github, config, *, require_binding=False):
    identity, grant, authorization = authorize(env, github, config, require_binding=require_binding)
    return source_packet(consumer, env, identity, grant, github), authorization


def source_packet(consumer, env, identity, grant, github=None):
    """Common native discovery after the selected transport authorizes its caller."""
    from .github import snapshot, source_modes
    from .source import closure, discover

    selected = closure(consumer, identity["source_sha"], env.get("INFRA_PATHS", ""))
    sources = snapshot(consumer, identity["source_sha"], selected)
    spec = discover(consumer)
    pull_request = getattr(github, "pull_request_context", None)
    if isinstance(pull_request, dict):
        spec["pull_request"] = pull_request
    return packet("source", identity, spec | {"source_modes": source_modes(consumer, sources)}, grant, sources)


def approved(binding, prepared):
    require(
        isinstance(binding, str) and binding == prepared["binding"],
        "source review is absent or belongs to another source/run/attempt",
    )


def execution_copy(prepared, destination):
    """Stage the complete reviewed source bundle for native execution."""
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    for name, body in prepared["sources"].items():
        target = destination / name
        require(
            target.resolve().is_relative_to(destination.resolve()) and target != destination,
            "source bundle path escapes execution copy",
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("x", encoding="utf-8", newline="") as stream:
            stream.write(body)
        mode = prepared["specification"].get("source_modes", {}).get(name, "100644")
        require(mode in {"100644", "100755"}, "unsupported reviewed source mode")
        target.chmod(0o755 if mode == "100755" else 0o644)
    return destination


def only_stack(prepared):
    """The consumer's one native root; one saved plan covers it."""
    stacks = prepared["specification"]["stacks"]
    require(isinstance(stacks, list) and len(stacks) == 1, "exactly one native stack required")
    return stacks[0]


class Executor:
    # Set by stack(): the state snapshot read and the stack's local state file.
    snapshot: Snapshot
    state_file: Path

    def __init__(self, prepared, env, scratch, phase, *, bootstrap, config, adapter=OpenTofu):
        self.prepared, self.env = prepared, env
        self.bootstrap, self.config = bootstrap, config
        self.identity = prepared["identity"]
        self.phase = phase
        self.scratch = Path(scratch)
        self.scratch.mkdir(mode=0o700)
        self.adapter = adapter
        self.root = execution_copy(prepared, self.scratch / "source")
        self.repository = prepared["approved_scope"]["github"]["repository"]
        self.store = GitState(
            self.scratch / "git",
            self.identity["repository_id"],
            self.repository,
            state_repository=bootstrap.state_repository,
            token=env["INFRA_STATE_TOKEN"],
        )
        require(bootstrap.state_age_key, "this job holds no state identity")
        # Decryption also accepts the identity a rotation is moving away from; encryption never does.
        self.identity_key = bootstrap.state_identities
        self.executable = sops.binary(self.scratch)
        self.initial = None
        from . import state_codec

        project = env.get("INFRA_PROJECT_AGE_RECIPIENT", "")
        targets = [bootstrap.state_age_recipient]
        if config.recovery_recipient:
            targets.insert(0, config.recovery_recipient)
        if self.repository.lower() == bootstrap.state_repository.lower():
            if project:
                targets.append(project)
            targets = list(dict.fromkeys(targets))
        else:
            require(project and project not in targets, "a distinct project age recipient is required")
            targets.append(project)
        self.recipients = state_codec.recipients(targets)
        sops.encrypt_recovery(self.executable, b"{}", self.recipients)
        exports = prepared["approved_scope"].get("exports", {})
        self.export_recipients = {}
        extra_recipients = []
        for name, explicit in exports.items():
            if explicit:
                export_targets = list(
                    dict.fromkeys(([config.recovery_recipient] if config.recovery_recipient else []) + list(explicit))
                )
                resolved = state_codec.export_recipients(export_targets)
                for recipient in resolved:
                    if recipient not in self.recipients and recipient not in extra_recipients:
                        extra_recipients.append(recipient)
            else:
                resolved = list(self.recipients)
            self.export_recipients[name] = resolved
        if extra_recipients:
            sops.encrypt_recovery(self.executable, b"{}", extra_recipients)

    def stack(self, specification, expected=None):
        from . import state_codec

        commit = self.env.get("INFRA_STATE_COMMIT", "") if self.identity["operation"] == "preview" else ""
        self.snapshot = self.store.snapshot(commit)
        if expected is not None:
            require(self.snapshot.blob == expected, "consumer state differs from the reviewed snapshot")
        encrypted = self.store.read(self.snapshot)
        directory = source_path(self.root, specification["directory"], directory=True)
        self.state_file = directory / "terraform.tfstate"
        require(not self.state_file.exists(), "infrastructure state is supplied by the workflow")
        if encrypted is not None:
            self.initial = state_codec.decrypt_state(self.executable, encrypted, self.identity_key)
            private_write(self.state_file, self.initial)
        providers = self.prepared["specification"].get("providers", [])
        self.provider_credentials, use_oidc, files = {}, False, {}
        if providers:
            payload = self.config.provider_payload(self.phase, self.executable, self.bootstrap.config_age_key)
            self.provider_credentials, use_oidc, files = login(
                payload,
                providers,
                self.repository,
                self.bootstrap.state_repository,
                self.env,
                self.bootstrap.reserved_audiences,
            )
        redaction.protect_credentials(self.provider_credentials)
        environment = process_environment(self.env) | self.provider_credentials
        tokens = None
        if use_oidc or files:
            for name in ("ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
                require(self.env.get(name), "GitHub OIDC capability required for native provider login")
                if use_oidc:
                    environment[name] = self.env[name]
            if files:
                tokens = partial(
                    token_environment,
                    files,
                    self.env["ACTIONS_ID_TOKEN_REQUEST_URL"],
                    self.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"],
                    self.scratch,
                )
        plan_key = run_plan_key(
            self.bootstrap.saved_plans_master,
            self.identity["repository_id"],
            self.identity["run_id"],
            self.identity["source_sha"],
        )
        redaction.protect(plan_key)
        instance = self.adapter(
            directory, self.scratch / specification["id"], environment, plan_key=plan_key, tokens=tokens
        )
        instance.set_inputs(json.loads(self.env.get("INFRA_PROJECT_INPUTS") or "{}"))
        instance.initialize()
        return instance


def reject_private_evidence(body, *private_values):
    """Prevent accidental known-value leaks; execution review still covers code."""

    def visit(value):
        if isinstance(value, dict):
            for item in value.values():
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, str) and len(value) >= 8:
            require(
                value.encode() not in body and json.dumps(value)[1:-1].encode() not in body,
                "verification evidence contains private credential data",
            )

    for value in private_values:
        visit(value)
