"""The `odoo` adapter: reviewed Odoo records through the pinned `@godoo-dev/stateman`, with a login issued per job."""

import json
from pathlib import Path
import shutil
from urllib.parse import urlsplit

from . import redaction
from .adapter import Adapter
from .contracts import require
from .opentofu import ToolFailure, command, process_environment, run_failure

TOOL = Path(__file__).resolve().parents[1] / "odoo-tool"
TOOL_FILES = ("package.json", "package-lock.json", "tsconfig.json", "connection.mjs")
# The other place for the definitions, beside static content and `options.json`.
DEFINITIONS = "odoo-resources"
# What stateman loads as a module, in every directory below the one it is given.
MODULES = {".ts", ".mts", ".js", ".mjs"}

# How a review and the report name an operation; any other one updates a record.
ACTIONS = {"adopt": ["no-op"]} | {name: [name] for name in ("create", "delete", "archive", "activate", "deactivate")}
# Fields whose name looks secret but only says which record this is.
IDENTIFIERS = {("ir.config_parameter", "key"), ("ir.ui.view", "key")}
NO_BEFORE = "An update shows the new values of its fields; stateman does not report the ones it replaces."


def valid_user(value):
    """The numeric ID of an Odoo user. An integer spelled in another base has another type here."""
    return type(value) is int and 0 < value < 1 << 31


def valid_fields(fields):
    """The user the stack runs as and, by name, the user of each runtime key."""
    keys = fields.get("runtime_keys")
    return (
        {"odoo_user"} <= set(fields) <= {"odoo_user", "runtime_keys"}
        and valid_user(fields["odoo_user"])
        and ("runtime_keys" not in fields or (isinstance(keys, dict) and bool(keys)))
        and all(valid_user(user) for user in (keys or {}).values())
    )


def environment(credentials):
    """The variables Odoo's client reads, from what the broker issued for the stack."""
    return {
        "ODOO_URL": credentials["url"],
        "ODOO_DB": credentials["database"],
        "ODOO_USER": credentials["login"],
        "ODOO_PASSWORD": credentials["api_key"],
    }


def modules(directory):
    """The modules directly in a directory, without type declarations and the hidden files stateman skips."""
    return [
        path
        for path in directory.iterdir()
        if path.is_file()
        and path.suffix in MODULES
        and not path.name.startswith(".")
        and not path.name.endswith((".d.ts", ".d.mts"))
    ]


def definitions(directory):
    nested = directory / DEFINITIONS
    return nested if nested.exists() else directory


def secret_field(model, name):
    if (model, name) in IDENTIFIERS:
        return False
    # A system parameter may hold anything, and only its key says what.
    return redaction.secret_name(name) or "PASS" in name.upper() or (model, name) == ("ir.config_parameter", "value")


def concealed(model, value, secret=False):
    """`value` without what its field name marks as secret, which failure detail then hides too."""
    if isinstance(value, dict):
        return {key: concealed(model, item, secret or secret_field(model, key)) for key, item in value.items()}
    if isinstance(value, list):
        return [concealed(model, item, secret) for item in value]
    if not secret or value in (None, "") or isinstance(value, bool):
        return value
    redaction.protect(value if isinstance(value, str) else json.dumps(value), mask=False)
    return {"redacted": True}


def changes(plan):
    """The operations of a stateman plan in the form every review reads."""
    result = []
    for operation in plan["operations"]:
        model = operation["model"]
        entry = {
            "address": operation["externalId"],
            "type": model,
            "operation": operation["key"],
            "actions": ACTIONS.get(operation["type"], ["update"]),
            "after": concealed(model, operation["values"]),
        }
        if "id" in operation:
            entry["id"] = operation["id"]
        if "before" in operation:
            entry["before"] = concealed(model, operation["before"])
        if operation["type"] == "adopt":
            entry["importing"] = {"id": operation["id"]}
        result.append(entry)
    # Last, when every secret of every operation is known.
    return redaction.scrubbed(result)


def document(data):
    """The JSON object in a tool's output, empty when there is none."""
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def failure_details(result, stderr):
    """Why stateman failed: the operations Odoo refused, what kept it from confirming the rest, its own error."""
    details = [
        f"{item['operation']['key']}: {item.get('message')}"
        for item in result.get("results", [])
        if item["status"] == "failed"
    ]
    if not details and "drift" in result:
        remaining = ", ".join(operation["key"] for operation in result["drift"]["operations"])
        details.append("Odoo still differs after apply: " + remaining)
    elif not details and "verificationError" in result:
        details.append(f"the applied records could not be read back ({document_code(result['verificationError'])})")
    # A definition may print lines of its own.
    errors = [error for line in stderr.splitlines() if "message" in (error := document(line))]
    details += [f"{document_code(error)}: {error['message']}" for error in errors[-1:]]
    return details or ["no readable result"]


def document_code(error):
    return error.get("code", "ERROR") if isinstance(error, dict) else "ERROR"


class Odoo(Adapter):
    """Stateman's recovery journal is the state: the records themselves live in Odoo, found by their XML IDs."""

    STATE = ".sops.json"

    @staticmethod
    def discover(directory):
        """Definitions in one place, without anything that could stand in for the tool, its connection or its state."""
        for path in sorted(directory.rglob("*")):
            require(
                not path.is_symlink()
                and path.name not in {"node_modules", "package.json"}
                and not path.name.startswith(("connection.", "recovery.json")),
                f"an odoo stack must not contain {path.relative_to(directory)}",
            )
        options, nested = directory / "options.json", directory / DEFINITIONS
        require(options.is_file() or not options.exists(), "options.json of an odoo stack must be a file")
        require(nested.is_dir() or not nested.exists(), f"{DEFINITIONS} of an odoo stack must be a directory")
        require(
            not nested.exists() or not modules(directory),
            f"an odoo stack keeps its definitions either directly in its directory or in {DEFINITIONS}/, not in both",
        )
        require(
            any(path.suffix in {".ts", ".mjs"} for path in modules(definitions(directory))),
            f"an odoo stack needs a .ts or .mjs definition directly in its directory or in {DEFINITIONS}/, "
            "also after the last record is removed",
        )
        # No provider login is ever added to the issued one.
        return []

    def __init__(self, directory, scratch, env, plan_key=None, tokens=None):
        super().__init__(directory, scratch, env, plan_key, tokens)
        # Below the installed tool, where definitions find it, and out of reach of files `discover` never checked.
        self.directory = Path(shutil.copytree(self.directory, self.scratch / "stack"))
        self.state_file = self.scratch / "recovery.json"
        # Neither npm nor a definition reads the runner's home or leaves a file there.
        self.env["HOME"] = str(self.scratch)
        self.inputs = {}
        self.result = {}
        # An error names the host alone, which the login's registered URL does not cover.
        redaction.protect(urlsplit(self.env.get("ODOO_URL", "")).hostname, mask=False)

    def set_inputs(self, values):
        require(
            isinstance(values, dict) and all(name.isascii() and name.isidentifier() for name in values),
            "project inputs of an odoo stack require variable names",
        )
        # The job registered only the strings among them; as text, numbers are registered too.
        redaction.protect_tree(json.loads(json.dumps(values, allow_nan=False), parse_int=str, parse_float=str))
        self.inputs = {
            f"PROJECT_INPUT_{name}": value if isinstance(value, str) else json.dumps(value)
            for name, value in values.items()
        }

    def initialize(self):
        for name in TOOL_FILES:
            shutil.copyfile(TOOL / name, self.scratch / name)
        # The installer gets none of the stack's logins, and no package runs code while it is installed.
        command(
            ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], self.scratch, process_environment(self.env)
        )

    def _stateman(self, name, *args, env):
        """Run one command from the workflow's own directory: a `tsconfig.json` there could redirect its imports."""
        connection = ["--connection", str(self.scratch / "connection.mjs"), "--journal", str(self.state_file)]
        ran = command(
            [str(self.scratch / "node_modules/.bin/stateman"), name, *args, *connection],
            self.scratch,
            self.env | env,
            allowed=range(256),
        )
        # Only apply reports a result there; beside a plan, a definition may print anything.
        self.result = document(ran.stdout) if name == "apply" else {}
        if ran.returncode:
            details = failure_details(self.result, ran.stderr.decode("utf-8", "replace"))
            raise run_failure(f"stateman {name}", "odoo", ran.returncode, details)

    def preview(self):
        """Evaluate the definitions and save stateman's plan, which holds every value apply will write."""
        options = self.directory / "options.json"
        self._stateman(
            "plan",
            str(definitions(self.directory)),
            "--out",
            str(self.plan),
            *(["--options", str(options)] if options.is_file() else []),
            env=self.inputs,
        )
        # The file, because a definition may print to stateman's standard output.
        resources = changes(json.loads(self.plan.read_bytes()))
        updates = [entry for entry in resources if entry["actions"] == ["update"]]
        return {
            "status": "changes" if resources else "no_changes",
            # Stateman compares the definitions with Odoo: an edit on either side looks the same.
            "drift_observed": False,
            "effects": {"resources": resources},
            "limitations": [NO_BEFORE] if any("before" not in entry for entry in updates) else [],
        }

    def apply(self):
        """Apply exactly the saved plan, without evaluating the definitions again.

        Stateman refuses the plan when the database, the journal or anything it read has changed since. The user is
        not part of it: the signed scope names the one that both jobs log in as.
        """
        require(self.plan.is_file(), "apply requires a saved plan")
        # Registers what the review concealed: an error of Odoo may quote it.
        changes(json.loads(self.plan.read_bytes()))
        self._stateman("apply", str(self.plan), env={"INFRA_ODOO_WRITES": "true"})

    def resources(self):
        """The managed records, as stateman read them again after it applied the plan."""
        if "drift" not in self.result:
            raise ToolFailure("stateman did not read the records again")
        fresh = self.result["drift"]
        return redaction.scrubbed(
            [
                {"address": item["externalId"], "type": item["model"], "id": fresh["bindings"][item["externalId"]]}
                for item in fresh["resources"]
                if item["externalId"] in fresh["bindings"]
            ]
        )
