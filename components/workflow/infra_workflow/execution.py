"""Shared operations, with scheduler-produced review bindings as explicit inputs."""

from functools import partial
import json
from pathlib import Path
import shutil

from . import redaction, sops
from .contracts import Rejected, require, sha256, source_path
from .opentofu import process_environment, run_plan_key
from .git_state import GitState, private_write
from .issued import LOGINS, STACKS, issued_providers, split, tenant_variable
from .review import packet
from .providers import login, token_environment
from .signed_scope import authorize
from .source import ADAPTERS, closure, discover


def prepare(consumer, env, github, config, *, require_binding=False):
    identity, grant, authorization = authorize(env, github, config, require_binding=require_binding)
    return source_packet(consumer, env, identity, grant, github), authorization


def source_packet(consumer, env, identity, grant, github=None):
    """Common native discovery after the selected transport authorizes its caller."""
    from .github import snapshot, source_modes

    selected = closure(consumer, identity["source_sha"], grant["stacks"], env.get("INFRA_PATHS", ""))
    sources = snapshot(consumer, identity["source_sha"], selected)
    spec = discover(consumer, grant["stacks"], grant["signed_scope"]["context"]["owner_id"])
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


def project_inputs(env, stacks):
    """The `project-inputs` secret: one map of inputs per declared stack ID."""
    try:
        values = json.loads(env.get("INFRA_PROJECT_INPUTS") or "{}")
    except ValueError:
        values = None
    # The refusal names nothing it read: a secret in another shape may hold a value where an ID belongs.
    if not (
        isinstance(values, dict)
        and set(values) <= {stack["id"] for stack in stacks}
        and all(isinstance(inputs, dict) for inputs in values.values())
    ):
        raise Rejected("project-inputs must map declared stack IDs to their inputs; see docs/adapters.md")
    return values


def state_name(stack):
    """The name of a stack's state on the state branch, None when its tool keeps none."""
    suffix = ADAPTERS[stack["adapter"]].STATE
    return None if suffix is None else stack["id"] + suffix


class Executor:
    """Runs the declared stacks one after another, each with only its own source copy, logins and inputs."""

    def __init__(self, prepared, env, scratch, phase, *, bootstrap, config):
        self.prepared, self.env = prepared, env
        self.bootstrap, self.config = bootstrap, config
        self.identity = prepared["identity"]
        self.phase = phase
        self.scratch = Path(scratch)
        self.scratch.mkdir(mode=0o700)
        self.stacks = prepared["specification"]["stacks"]
        self.inputs = project_inputs(env, self.stacks)
        for stack in self.stacks:
            variables = {tenant_variable(name) for name in stack.get("tenant_logins", [])}
            require(
                variables.isdisjoint(self.inputs.get(stack["id"], {})),
                "project-inputs sets a variable that receives the login of another tenant; see docs/usage.md",
            )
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
        self._select_recipients()
        # Login variables by stack ID; the values of file profiles join them in `private_values` only.
        self.provider_credentials: dict[str, dict[str, str]] = {}
        self.private_values = [self.inputs]
        self._load_states()

    def _select_recipients(self):
        from . import state_codec

        config = self.config
        project = self.env.get("INFRA_PROJECT_AGE_RECIPIENT", "")
        targets = [self.bootstrap.state_age_recipient]
        if config.recovery_recipient:
            targets.insert(0, config.recovery_recipient)
        if self.repository.lower() == self.bootstrap.state_repository.lower():
            if project:
                targets.append(project)
            targets = list(dict.fromkeys(targets))
        else:
            require(project and project not in targets, "a distinct project age recipient is required")
            targets.append(project)
        self.recipients = state_codec.recipients(targets)
        sops.encrypt_recovery(self.executable, b"{}", self.recipients)
        exports = self.prepared["approved_scope"].get("exports", {})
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

    def _load_states(self):
        """Read every stack's state from one snapshot, which publication then advances."""
        commit = self.env.get("INFRA_STATE_COMMIT", "") if self.identity["operation"] == "preview" else ""
        self.snapshot = self.store.snapshot(commit)
        names = {stack["id"]: name for stack in self.stacks if (name := state_name(stack)) is not None}
        orphans = sorted({name for name, _ in self.snapshot.states} - set(names.values()))
        # Otherwise a renamed or dropped stack would leave its resources unmanaged, or plan them anew.
        require(not orphans, "infra/scope.md declares no stack for existing state: " + ", ".join(orphans))
        self.states = {}
        for stack in self.stacks:
            if stack["id"] in names:
                encrypted = self.store.read(self.snapshot, names[stack["id"]])
                # A blob that exists is always decrypted: an empty one is damage, not absent state.
                self.states[stack["id"]] = (
                    None
                    if encrypted is None
                    else ADAPTERS[stack["adapter"]].decrypt_state(self.executable, encrypted, self.identity_key)
                )

    def state_blobs(self):
        """The state blob of each stack that keeps state, empty before its first apply."""
        names = {stack["id"]: state_name(stack) for stack in self.stacks}
        return {stack_id: self.snapshot.state(name) for stack_id, name in names.items() if name is not None}

    def export_path(self, name):
        return f"{self.store.outputs_prefix}{name}.sops.json"

    def exported_to(self, path, recipients):
        """Whether the snapshot holds this export file, encrypted to exactly these recipients."""
        from . import state_codec

        blob = dict(self.snapshot.outputs).get(path)
        return blob is not None and state_codec.sops_recipients(self.store.read_blob(blob)) == set(recipients)

    def runtime_keys_due(self, stack):
        """What a review reads about each runtime key `apply` has minted for lack of its export file, by name."""
        return {
            name: {
                "address": "runtime_keys." + name,
                "type": "runtime_key",
                "actions": ["create"],
                "after": {"user": user, "recipients": self.export_recipients[name]},
            }
            for name, user in stack.get("runtime_keys", {}).items()
            if not self.exported_to(self.export_path(name), self.export_recipients[name])
        }

    def _issued(self, name):
        """What the broker issued to this job under the name of a stack or a login. Nothing else stands in for it."""
        issued = json.loads(self.env.get("INFRA_ISSUED") or "{}")
        require(name in issued, f"the broker issued no login for {name}")
        return issued[name]

    def _login(self, stack):
        """The stack's provider logins: the tenant's shared ones, and those the broker issued for this job."""
        # An issued login replaces the shared one of its provider, which then never comes near the stack.
        own = issued_providers(stack, self.config.issued_logins.get(self.phase, ()))
        credentials, use_oidc, files = self._shared_login([name for name in stack["providers"] if name not in own])
        issued = {}
        if stack["adapter"] in STACKS:
            issued |= STACKS[stack["adapter"]].environment(self._issued(stack["id"]))
        for provider in own:
            issued |= LOGINS[provider].environment(self._issued(provider))
        names = {*credentials, *files, *(name for _, values in files.values() for name in values)}
        require(names.isdisjoint(issued), "a provider profile sets a variable of the login issued for this stack")
        return credentials | issued, use_oidc, files

    def _shared_login(self, providers):
        if not providers:
            return {}, False, {}
        return login(
            self.config.provider_payload(self.phase, self.executable, self.bootstrap.config_age_key),
            providers,
            self.repository,
            self.bootstrap.state_repository,
            self.env,
            self.bootstrap.reserved_audiences,
            self.config.workflow_repository,
        )

    def _tenant_logins(self, stack):
        """The logins of other tenants the stack's source has variables for, by variable.

        Inputs, not provider credentials: the consumer's verifier is handed those.
        """
        values = {
            tenant_variable(name): LOGINS[split(name)[1]].tenant_value(self._issued(name))
            for name in stack.get("tenant_logins", [])
        }
        self.private_values.append(values)
        for value in values.values():
            redaction.protect(value)
        return values

    def _area(self, stack):
        return self.scratch / "stacks" / stack["id"]

    def stack(self, stack):
        """Prepare one stack's tool; `discard` removes everything it held when its turn is over."""
        area = self._area(stack)
        area.parent.mkdir(mode=0o700, exist_ok=True)
        require(not any(area.parent.iterdir()), "an earlier stack's files could not be removed")
        area.mkdir(mode=0o700)
        root = execution_copy(self.prepared, area / "source")
        credentials, use_oidc, files = self._login(stack)
        self.provider_credentials[stack["id"]] = credentials
        self.private_values += [credentials, *(values for _, values in files.values())]
        redaction.protect_credentials(credentials)
        environment = process_environment(self.env) | credentials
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
                    area,
                )
        plan_key = run_plan_key(
            self.bootstrap.saved_plans_master,
            self.identity["repository_id"],
            self.identity["run_id"],
            self.identity["source_sha"],
            stack["id"],
        )
        redaction.protect(plan_key)
        instance = ADAPTERS[stack["adapter"]](
            source_path(root, stack["path"], directory=True),
            area / "work",
            environment,
            plan_key=plan_key,
            tokens=tokens,
        )
        state = self.states.get(stack["id"])
        if state is not None:
            assert instance.state_file is not None
            private_write(instance.state_file, state)
        instance.set_inputs(self.inputs.get(stack["id"], {}))
        if tenants := self._tenant_logins(stack):
            instance.set_ephemeral_inputs(tenants)
        instance.initialize()
        return instance

    def discard(self, stack):
        """Remove a finished stack's plaintext state, plan and tool files.

        A failure here must not hide the stack's own; `stack` refuses to start beside what is left.
        """
        shutil.rmtree(self._area(stack), ignore_errors=True)

    def preview(self, area):
        """Preview each stack against the same snapshot; write its sealed plan and return the review document."""
        plans = Path(area) / "plans"
        plans.mkdir(mode=0o700)
        entries, exported = [], set()
        runtime_keys = {name for stack in self.stacks for name in stack.get("runtime_keys", {})}
        for stack in self.stacks:
            try:
                instance = self.stack(stack)
                preview = instance.preview(self.export_recipients) if instance.EXPORTS else instance.preview()
                sealed = instance.seal_plan(self.executable, self.bootstrap.state_age_recipient)
            finally:
                self.discard(stack)
            if instance.EXPORTS:
                outputs = preview["effects"]["outputs"]
                names = {n for n in self.export_recipients if n in outputs and outputs[n]["actions"] != ["delete"]}
                require(names.isdisjoint(exported), "two stacks produce the same exported output")
                exported |= names
                # Also one that is being deleted: its file would pass for the key's.
                require(runtime_keys.isdisjoint(outputs), "a runtime key has the name of an OpenTofu output")
            if due := self.runtime_keys_due(stack):
                effects = preview["effects"] | {"resources": [*preview["effects"]["resources"], *due.values()]}
                preview = preview | {"status": "changes", "effects": effects}
            private_write(plans / f"{stack['id']}.plan", sealed)
            entries.append({"id": stack["id"], "preview": preview | {"plan_sha256": sha256(sealed)}})
        return {
            "source_sha": self.identity["source_sha"],
            "state_commit": self.snapshot.commit,
            "state_blobs": self.state_blobs(),
            "stacks": entries,
        }


def reject_private_evidence(body, *private_values):
    """Prevent accidental known-value leaks; execution review still covers code."""

    def visit(value):
        if isinstance(value, dict):
            for item in value.values():
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            # The form in which a tool receives a numeric input.
            visit(json.dumps(value))
        elif isinstance(value, str) and len(value) >= 8:
            require(
                value.encode() not in body and json.dumps(value)[1:-1].encode() not in body,
                "verification evidence contains private credential data",
            )

    for value in private_values:
        visit(value)
