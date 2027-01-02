"""The `opentofu` adapter: one saved-plan lifecycle per admitted OpenTofu root."""

import base64
import binascii
import hashlib
import hmac
from io import BytesIO
from itertools import islice
import json
from pathlib import Path
import re
import subprocess

from infra_workflow import redaction
from infra_workflow.adapter import Adapter
from infra_workflow.contracts import Rejected, classify_plan, require, sha256, source_path
from infra_workflow.git_state import private_write

PROVIDER = re.compile(
    r'^provider "registry\.(?:opentofu\.org|terraform\.io)/'
    r'([a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*)"',
    re.MULTILINE | re.IGNORECASE | re.ASCII,
)


BASE_ENVIRONMENT = {
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "RUNNER_TEMP",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NIX_SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
}


def process_environment(env):
    """Base process environment without unrelated CI or verification credentials."""
    return {key: value for key, value in env.items() if key in BASE_ENVIRONMENT}


class ToolFailure(RuntimeError):
    def __init__(self, message, diagnostic=None):
        super().__init__(message)
        self.diagnostic = diagnostic
        self.detail = None


def key_bytes(key):
    """The 32 bytes of a base64 256-bit key."""
    require(isinstance(key, str) and len(key) == 44, "explicit 256-bit saved-plan key required")
    try:
        decoded = base64.b64decode(key, validate=True)
    except (ValueError, binascii.Error):
        decoded = b""
    require(len(decoded) == 32, "explicit 256-bit saved-plan key required")
    return decoded


def run_plan_key(key, repository_id, run_id, source_sha, stack_id):
    """One stack's plan passphrase in one run: HKDF-SHA256 (RFC 5869) of the saved-plan key.

    `info` binds the repository, the run, the source commit and the stack, not the attempt,
    so a re-run apply in the same run decrypts the plan. OpenTofu and every process it
    starts, such as providers and `local-exec`, see only this value: it decrypts this
    stack's plans of this run, never the long-lived key or another stack's or run's plans.
    """
    require(
        all(isinstance(v, str) and v and "\n" not in v for v in [repository_id, run_id, source_sha, stack_id]),
        "run identity required for the plan passphrase",
    )
    info = "infra-workflows saved plan\n" + "\n".join([repository_id, run_id, source_sha, stack_id])
    pseudorandom = hmac.new(b"\0" * 32, key_bytes(key), hashlib.sha256).digest()
    derived = hmac.new(pseudorandom, info.encode() + b"\x01", hashlib.sha256).digest()
    return base64.b64encode(derived).decode()


def plan_encryption(key):
    """`TF_ENCRYPTION` that encrypts saved plans with AES-GCM under `key`.

    OpenTofu 1.12 has no `static` key provider outside its tests, so the base64
    256-bit key is the PBKDF2 passphrase. Iterations slow the guessing of weak
    passphrases, which a 256-bit key does not need, so they are the fewest OpenTofu
    accepts. `enforced` requires plan encryption.
    """
    key_bytes(key)
    return (
        'key_provider "pbkdf2" "saved_plans" {\n  passphrase = "' + key + '"\n  iterations = 200000\n}\n'
        'method "aes_gcm" "saved_plans" {\n  keys = key_provider.pbkdf2.saved_plans\n}\n'
        "plan {\n  method = method.aes_gcm.saved_plans\n  enforced = true\n}\n"
    )


def redact(value, sensitive):
    """Follow OpenTofu's sensitivity tree without trusting property names.

    An empty sensitive attribute stays empty: it holds no value to hide, and showing it
    as redacted would present a credential that does not exist.
    """
    if sensitive is True:
        return value if value in (None, "", [], {}) else {"redacted": True}
    if isinstance(value, dict):
        return {
            key: redact(item, sensitive.get(key, False) if isinstance(sensitive, dict) else False)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            redact(item, sensitive[i] if isinstance(sensitive, list) and i < len(sensitive) else False)
            for i, item in enumerate(value)
        ]
    return value


INSTANCE_KEY = re.compile(r'\[(?:"(?:[^"\\]|\\.)*"|[0-9]+)\]')


# The module and the alias in the provider configuration a state records for an instance, before its own key.
RECORDED_INSTANCE = re.compile(r'(?:(module\.[^\[]+)\.)?provider\["[^"]*"\]\.([^\[]+)\[')


def provider_keys(plan):
    """The key of the provider configuration each resource block uses, by module path, mode, type and name.

    OpenTofu resolves it to the root's own configuration, such as `cloudflare.partner`, also for a child module
    that receives it.
    """
    keys = {}

    def visit(module, path):
        for block in module.get("resources", []):
            keys[path, block.get("mode"), block.get("type"), block.get("name")] = block.get("provider_config_key")
        for name, call in module.get("module_calls", {}).items():
            visit(call.get("module", {}), ".".join(filter(None, [path, "module", name])))

    visit(plan.get("configuration", {}).get("root_module", {}), "")
    return keys


def recorded_providers(state, item):
    """The provider configurations the raw state records for an instance itself and for its resource.

    An instance has its own when that configuration has several instances.
    """
    place = ("module", "mode", "type", "name")
    for resource in state.get("resources", []):
        if [resource.get(key) for key in place] != [item.get(key) for key in ("module_address", *place[1:])]:
            continue
        for instance in resource.get("instances", []):
            if (instance.get("index_key"), instance.get("deposed")) == (item.get("index"), item.get("deposed")):
                return instance.get("provider"), resource.get("provider")
    return None, None


def reviewable_changes(plan, state=None):
    """What a review reads of a plan, which was made from the raw `state`."""
    keys = provider_keys(plan)

    def provider(item):
        """The key its block names or, for what no block covers any more, the configuration the state recorded."""
        module = INSTANCE_KEY.sub("", item.get("module_address", ""))
        key = keys.get((module, item.get("mode"), item.get("type"), item.get("name")))
        own, resource = recorded_providers(state or {}, item)
        if key and own and item["change"]["actions"] == ["delete"]:
            # The block that remains decides, but not which instance of its configuration a removed one used.
            recorded = RECORDED_INSTANCE.match(own)
            # A configuration of a child module's own has that module before its name: `module.child:cloudflare.many`.
            module, _, name = key.rpartition(":")
            return own if recorded and (recorded[1] or "", recorded[2]) == (module, name.partition(".")[2]) else key
        return key or own or resource

    def change(item):
        detail = item["change"]
        before, after, unknown = detail.get("before"), detail.get("after"), detail.get("after_unknown", {})
        before = redact(before, detail.get("before_sensitive", False))
        after = redact(after, detail.get("after_sensitive", False))
        return {
            "address": item["address"],
            "type": item.get("type"),
            "provider_name": item.get("provider_name"),
            # Null when neither the source nor the state says which one it is.
            "provider_config_key": provider(item),
            "mode": item.get("mode"),
            "actions": detail["actions"],
            **({"importing": {"id": {"redacted": True}}} if detail.get("importing") is not None else {}),
            **({"previous_address": item["previous_address"]} if "previous_address" in item else {}),
            "before": before,
            "after": after,
            "after_unknown": unknown,
            "replace_paths": detail.get("replace_paths", []),
        }

    return {
        "resources": [change(item) for item in plan.get("resource_changes", [])],
        "drift": [change(item) for item in plan.get("resource_drift", [])],
        "outputs": {
            name: {
                "actions": item["actions"],
                "before": redact(item.get("before"), item.get("before_sensitive", False)),
                "after": redact(item.get("after"), item.get("after_sensitive", False)),
                "after_unknown": item.get("after_unknown", False),
            }
            for name, item in plan.get("output_changes", {}).items()
        },
    }


def diagnostics(stdout):
    for line in BytesIO(stdout[-1048576:]):
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(event, dict) and event.get("type") == "diagnostic":
            diagnostic = event.get("diagnostic")
            if isinstance(diagnostic, dict) and diagnostic.get("severity") == "error":
                yield diagnostic


def failure_stage(diagnostic):
    detail = diagnostic.get("detail")
    if not isinstance(detail, str):
        return "opentofu", None
    # A resource may wrap the provider error ("Error creating tailnet key: "), and the HTTP client
    # may wrap it with a method and URL.
    detail = re.sub(r"^Error [a-z]+ [a-z ]+: ", "", detail, count=1)
    detail = re.sub(r'^[A-Za-z]+ "[^"\r\n]+": ', "", detail, count=1)
    if detail.startswith(("failed to fetch ID token: ", "fetched ID token is invalid: ")):
        status = re.match(
            r"failed to fetch ID token: github oidc token endpoint returned ([1-5][0-9]{2})(?:[ :]|$)", detail
        )
        return "oidc_request", status[1] if status else None
    if detail.startswith(
        (
            "token exchange failed with status ",
            "unexpected token exchange request error: ",
            "failed to create token exchange request: ",
            "failed to decode token exchange response: ",
        )
    ):
        status = re.match(r"token exchange failed with status ([1-5][0-9]{2}):", detail)
        return "token_exchange", status[1] if status else None
    # Provider API clients such as Tailscale's end their errors with the HTTP status: "<message> (403)".
    status = re.search(r" \(([1-5][0-9]{2})\)\s*$", detail)
    if status:
        return "provider_api", status[1]
    return "opentofu", None


def command(args, cwd, env, allowed=(0,)):
    # No shared standard input: npm makes the one it inherits non-blocking, and Ansible refuses to start on such a one.
    result = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=1200)
    if result.returncode not in allowed:
        # Provider logs can contain values and are not reported. OpenTofu's one-line summaries and,
        # for native JSON runs, each error's address and detail are reported with every known
        # credential and input value removed; the configuration snippet is withheld.
        for name, value in env.items():
            if name not in BASE_ENVIRONMENT and name not in redaction.PUBLIC_NAMES and name != "TF_DATA_DIR":
                redaction.protect(value, mask=False)
        summaries = [
            line.strip()
            for line in result.stderr.decode("utf-8", "replace").splitlines()
            if line.strip().startswith("Error: ")
        ][:3]
        native_json = args[0] == "tofu" and args[1] in {"plan", "apply"} and "-json" in args
        diagnostic, details = None, []
        if native_json:
            errors = list(islice(diagnostics(result.stdout), 3))
            details = [error_detail(error) for error in errors]
            details = [detail for detail in details if detail]
            if details:
                summaries = []
            stage, status = next(
                (cause for error in errors if (cause := failure_stage(error))[0] != "opentofu"), ("opentofu", None)
            )
            diagnostic = {"stage": stage, "exit_code": result.returncode}
            if status:
                diagnostic["http_status"] = int(status)
        reported = [shorten(redaction.redacted(line), 200) for line in summaries] + details
        failure = ToolFailure(
            f"{Path(args[0]).name} {args[1]} failed (exit {result.returncode}); effects require inspection"
            + "".join("; " + line for line in reported),
            diagnostic,
        )
        failure.detail = shorten(" | ".join(details), 1000) if details else None
        raise failure
    return result


def shorten(text, limit):
    return text if len(text) <= limit else text[: limit - 1] + "…"


def run_failure(tool, stage, exit_code, details):
    """The failure of another adapter's tool, with `details` scrubbed; known secrets go before anything is cut."""
    lines = []
    for detail in details[:3]:
        text = "".join(character if character.isprintable() else " " for character in redaction.redacted(detail))
        lines.append(shorten(" ".join(text.split()), 500))
    failure = ToolFailure(
        "; ".join([f"{tool} failed (exit {exit_code}); effects require inspection", *lines]),
        {"stage": stage, "exit_code": exit_code},
    )
    failure.detail = shorten(" | ".join(lines), 1000) or None
    return failure


def error_detail(error):
    """`Error: <summary>: <address>: <detail>` on one line, known secrets removed before shortening."""
    parts = [error.get(key) for key in ("summary", "address", "detail")]
    parts = [" ".join(redaction.redacted(part).split()) for part in parts if isinstance(part, str) and part.strip()]
    if not parts:
        return None
    return shorten("Error: " + ": ".join(parts), 500)


class OpenTofu(Adapter):
    STATE = ".enc.tfstate"
    EXPORTS = True

    @staticmethod
    def discover(directory):
        """A native root without OpenTofu's own working files; its lockfile names the providers."""
        require(
            any(p.is_file() for pattern in ("*.tf", "*.tf.json") for p in directory.glob(pattern)),
            "an opentofu stack must retain a native OpenTofu root, including after resource removal",
        )
        require(
            not any(p for pattern in ("terraform.tfstate*", ".terraform", "*.tfplan") for p in directory.glob(pattern)),
            "an opentofu stack must not commit OpenTofu state, plans or its .terraform directory",
        )
        if not (directory / ".terraform.lock.hcl").is_file():
            return []
        locked = source_path(directory, ".terraform.lock.hcl").read_text()
        return sorted({address.lower() for address in PROVIDER.findall(locked)})

    def __init__(self, directory, scratch, env, plan_key=None, tokens=None):
        """Use a private work area for the native saved plan."""
        super().__init__(directory, scratch, env, plan_key, tokens)
        self.state_file = self.directory / "terraform.tfstate"
        # The state view `encrypt_state` read, with the digest of the state it describes.
        self.state_view = None
        self.ephemeral = set()
        for key in list(self.env):
            require(not key.startswith("TF_CLI_ARGS"), "ambient OpenTofu CLI arguments rejected")
            require(not key.startswith("TF_VAR_"), "ambient OpenTofu variables rejected")
            require(key != "TF_ENCRYPTION", "ambient OpenTofu encryption rejected")
        self.env.update(TF_IN_AUTOMATION="1", TF_INPUT="0", TF_DATA_DIR=str(self.scratch / "data"))
        self.encryption = {} if self.plan_key is None else {"TF_ENCRYPTION": plan_encryption(self.plan_key)}

    def run(self, *args, allowed=(0,)):
        env = self.env
        # Only commands that write or read the saved plan get its key: OpenTofu spends CPU
        # deriving the encryption key in every command that loads state or a plan.
        if args[0] in {"plan", "apply"} or str(self.plan) in args:
            env = env | self.encryption
        if self.tokens and args[0] in {"plan", "apply"}:
            with self.tokens() as credentials:
                return command(["tofu", *args], self.directory, env | credentials, allowed)
        return command(["tofu", *args], self.directory, env, allowed)

    def initialize(self):
        version = json.loads(self.run("version", "-json").stdout)["terraform_version"]
        require(version == "1.12.5", "unsupported OpenTofu version")
        self.run("init", "-backend=false", "-input=false", "-no-color", "-lockfile=readonly")
        self.run("validate", "-no-color")

    def set_inputs(self, values):
        require(
            isinstance(values, dict) and all(name.isascii() and name.isidentifier() for name in values),
            "project provider inputs require native variable names",
        )
        self.env.update(
            {
                f"TF_VAR_{name}": value if isinstance(value, str) else json.dumps(value, allow_nan=False)
                for name, value in values.items()
            }
        )

    def set_ephemeral_inputs(self, values):
        self.set_inputs(values)
        self.ephemeral |= values.keys()

    def preview(self, exports=()):
        """Write the saved plan and describe it; with `plan_key` the file is ciphertext."""
        self.plan.unlink(missing_ok=True)
        result = self.run(
            "plan",
            "-input=false",
            "-no-color",
            "-json",
            "-lock-timeout=60s",
            "-detailed-exitcode",
            "-out=" + str(self.plan),
            allowed=(0, 2),
        )
        data = json.loads(self.run("show", "-json", str(self.plan)).stdout)
        status = classify_plan(result.returncode, data)
        # By OpenTofu's own reading, whatever the source looked like. Without it the plan just saved may hold the value.
        variables = data.get("configuration", {}).get("root_module", {}).get("variables", {})
        for name in sorted(self.ephemeral):
            declared = variables.get(name, {})
            if not (declared.get("ephemeral") is True and declared.get("sensitive") is True):
                self.plan.unlink()
                raise Rejected(f"variable {name} must be ephemeral and sensitive, which OpenTofu does not read it as")
        config_outputs = data.get("configuration", {}).get("root_module", {}).get("outputs", {})
        planned_outputs = data.get("planned_values", {}).get("outputs", {})
        output_changes = data.get("output_changes", {})
        for name in exports:
            if name in config_outputs:
                require(config_outputs[name].get("sensitive") is True, "exported output must be marked sensitive")
            if name in planned_outputs:
                require(planned_outputs[name].get("sensitive") is True, "exported output must be marked sensitive")
            if name in output_changes and output_changes[name].get("actions") != ["delete"]:
                require(output_changes[name].get("after_sensitive") is True, "exported output must be marked sensitive")
        state = json.loads(self.state_file.read_bytes()) if self.state_file and self.state_file.is_file() else None
        effects = reviewable_changes(data, state)

        def unknown(value):
            if isinstance(value, dict):
                return any(unknown(item) for item in value.values())
            if isinstance(value, list):
                return any(unknown(item) for item in value)
            return value is True

        unresolved = any(
            unknown(item["after_unknown"])
            for item in [*effects["resources"], *effects["drift"], *effects["outputs"].values()]
        )
        return {
            "status": status,
            "drift_observed": bool(effects["drift"]),
            "effects": effects,
            "limitations": (["Unknown provider values are resolved during apply."] if unresolved else [])
            + (
                ["Import adopts an existing resource into this repository state; import identifiers are redacted."]
                if any("importing" in change for change in effects["resources"])
                else []
            ),
        }

    def apply(self):
        """Apply exactly the saved plan. OpenTofu refuses a stale plan, another
        configuration's plan and, with `plan_key`, a plan it cannot decrypt."""
        require(self.plan.is_file(), "apply requires a saved plan")
        require(
            not self.scratch.resolve().is_relative_to(self.directory.resolve()),
            "private apply scratch must be outside native source",
        )
        self.run("apply", "-input=false", "-no-color", "-json", str(self.plan))

    # OpenTofu wrote the plan as ciphertext under `plan_key`, which also authenticates it.
    def seal_plan(self, executable, recipient):
        del executable, recipient
        require(self.plan_key is not None, "a saved plan leaves the job only encrypted")
        return self.plan.read_bytes()

    def open_plan(self, sealed, executable, identity):
        del executable, identity
        private_write(self.plan, sealed)

    # The state codec keeps the readable part of the state reviewable in Git.
    @staticmethod
    def decrypt_state(executable, ciphertext, identity):
        from . import state_codec

        return state_codec.decrypt_state(executable, ciphertext, identity)

    def encrypt_state(self, executable, raw, recipients):
        from . import state_codec

        view = self.run("show", "-json", str(self.state_file)).stdout
        self.state_view = (sha256(raw), view)
        return state_codec.encrypt_state(executable, raw, state_codec.load(view), recipients)

    @staticmethod
    def state_changed(before, after):
        from . import state_codec

        old, new = ({k: v for k, v in state_codec.load(raw).items() if k != "serial"} for raw in (before, after))
        return old != new

    def outputs(self):
        """Return only explicitly nonsensitive native outputs."""
        values = json.loads(self.run("output", "-json").stdout)
        return {k: v["value"] for k, v in values.items() if v.get("sensitive") is False}

    def resources(self):
        view, state_file = None, self.directory / "terraform.tfstate"
        if self.state_view is not None and state_file.is_file():
            digest, candidate = self.state_view
            view = candidate if sha256(state_file.read_bytes()) == digest else None
        state = json.loads(self.run("show", "-json").stdout if view is None else view)
        result = []

        def visit(module):
            for resource in module.get("resources", []):
                if resource.get("mode") == "managed":
                    sensitive = resource.get("sensitive_values", {})
                    identifier = (
                        None
                        if sensitive is True or sensitive.get("id") is True
                        else resource.get("values", {}).get("id")
                    )
                    result.append({"address": resource["address"], "type": resource["type"], "id": identifier})
            for child in module.get("child_modules", []):
                visit(child)

        visit(state.get("values", {}).get("root_module", {}))
        return result
