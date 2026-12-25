"""The `ansible.microsoft.ad` adapter: one reviewed playbook against Active Directory, without saved plan or state."""

from io import BytesIO
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
from urllib.request import urlopen

import yaml

from infra_workflow import redaction
from infra_workflow.adapter import Adapter
from infra_workflow.contracts import encoded, require, sha256
from infra_workflow.git_state import private_write
from infra_workflow.opentofu import ToolFailure, command, process_environment, shorten

TOOL = Path(__file__).resolve().parents[1] / "ansible-tool"
COLLECTION_URL = "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts/"
# Name, version and archive SHA-256. ansible-core redirects its `ansible.builtin.json` callback to ansible.posix.
COLLECTIONS = (
    ("microsoft.ad", "1.12.1", "54c949639f5db705ca23140a20e7b0e3a724a44d805fd7edc664568faae5943b"),
    ("ansible.windows", "3.9.2", "d1452eb1fa6b55ec75a81be32daa08e9ab0d5086dc3ad5ec8687e3a80b366422"),
    ("ansible.posix", "2.2.2", "00a58c5d804c9adc99c3c3dc1b9f2246f4bb5f7337941440e0956f0e31c3b82b"),
)

PLAYBOOKS = ("playbook.yml", "site.yml")
PLUGIN_DIRECTORIES = {"collections", "library", "module_utils"}
VARIABLE_DIRECTORIES = {"group_vars", "host_vars"}
YAML_SUFFIXES = {"", ".yml", ".yaml", ".json"}
MODE_VARIABLE = re.compile(r"\bansible_(?:check|diff)_mode\b")

# Why a task or loop item may be skipped in preview: its condition, not check mode, decided it.
CONDITIONAL_SKIPS = {"Conditional result was False", "No items in the list"}
# How the pinned modules and actions say that check mode kept them from running.
MODE_SKIP = re.compile(
    r"not support check mode|check mode (?:is )?not (?:\(yet\) )?supported"
    r"|would have run if not in check mode|skipped, running in check mode",
    re.IGNORECASE,
)
# These say so in the message alone, which `no_log` hides.
SCRIPT_ACTIONS = {"command", "script", "shell", "win_command", "win_powershell", "win_shell"}
ADVISORY = (
    "Advisory preview: Ansible saves no plan. Apply runs the reviewed playbook again, on the directory as it then is."
)


def mode_dependence(body):
    """What in a YAML file makes the preview differ from apply by design, None if nothing does."""
    try:
        pending = list(yaml.compose_all(body, Loader=yaml.SafeLoader))
    except (yaml.YAMLError, UnicodeError, RecursionError):
        return "unreadable YAML"
    seen = {}
    while pending:
        node = pending.pop()
        # Aliases share a node, and may form a cycle.
        if id(node) in seen:
            continue
        seen[id(node)] = node
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if key.value == "check_mode" and str(value.value).lower() not in {"true", "yes"}:
                    return "a check_mode other than true"
                pending += [key, value]
        elif isinstance(node, yaml.SequenceNode):
            pending += node.value
        elif MODE_VARIABLE.search(node.value):
            return "ansible_check_mode or ansible_diff_mode"
    return None


def forbidden(directory, path):
    """What makes this file or directory inadmissible in the stack, None if nothing does."""
    if path.is_dir():
        return "plugins or collections" if path.name in PLUGIN_DIRECTORIES or path.name.endswith("plugins") else None
    if path.name == "ansible.cfg":
        return "Ansible configuration"
    if path.stat().st_mode & 0o111:
        return "an executable file"
    body = path.read_bytes()
    if b"$ANSIBLE_VAULT;" in body:
        return "Ansible Vault data"
    # A variable file is named after its host, so its suffix may be a domain's.
    readable = path.suffix.lower() in YAML_SUFFIXES or not VARIABLE_DIRECTORIES.isdisjoint(
        path.relative_to(directory).parts
    )
    return mode_dependence(body) if readable else None


def install_collections(directory):
    for name, version, digest in COLLECTIONS:
        with urlopen(f"{COLLECTION_URL}{name.replace('.', '-')}-{version}.tar.gz", timeout=60) as response:
            data = response.read(16 * (1 << 20) + 1)
        require(sha256(data) == digest, f"{name} collection digest differs")
        with tarfile.open(fileobj=BytesIO(data)) as archive:
            archive.extractall(directory / "ansible_collections" / name.replace(".", "/"), filter="data")


def literal(value):
    """`value` with every string marked so that Ansible never evaluates it as a template."""
    if isinstance(value, dict):
        # Ansible has no such mark for a key.
        require(
            not any(marker in key for key in value for marker in ("{{", "{%", "{#")),
            "a project input has a template in a key",
        )
        return {key: literal(item) for key, item in value.items()}
    if isinstance(value, list):
        return [literal(item) for item in value]
    if isinstance(value, str):
        return {"__ansible_unsafe": value}
    # The job registered only the strings among its inputs.
    redaction.protect(json.dumps(value), mask=False)
    return value


def scrubbed(value):
    """`value` without any registered secret, in keys, strings and numbers alike."""
    if isinstance(value, dict):
        return {redaction.redacted(key): scrubbed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrubbed(item) for item in value]
    if isinstance(value, str):
        return redaction.redacted(value)
    text = json.dumps(value)
    return value if redaction.redacted(text) == text else redaction.REDACTED


def loop_items(result):
    """The results of a loop's items, empty for a task without a loop. Under `no_log` they keep only their flags."""
    items = result.get("results")
    # A module may return a `results` of its own; that task counts as one.
    if not isinstance(items, list) or not all(
        isinstance(item, dict) and ("ansible_loop_var" in item or "censored" in item) for item in items
    ):
        return []
    return items


def unchecked(result):
    """Whether check mode skipped this task or one of its items, so that apply may do what no preview showed.

    The callback marks only a whole task as skipped, never a loop item, so items are judged by reason and message.
    """
    items = loop_items(result)
    # `no_log` may apply to the whole task or to single items.
    hidden = any("censored" in part for part in [result, *items])
    if hidden and (result.get("skipped") or result["action"].rsplit(".", 1)[-1] in SCRIPT_ACTIONS):
        return True
    if any(MODE_SKIP.search(str(part.get("msg", ""))) for part in [result, *items]):
        return True
    return bool(result.get("skipped")) and any(
        part.get("skip_reason") not in CONDITIONAL_SKIPS for part in items or [result]
    )


class Run:
    """What the JSON callback says about one `ansible-playbook` run, reduced to what may leave the job."""

    def __init__(self, stdout, directory):
        report = json.loads(stdout)
        self.entries, self.failures, self.unchecked = [], [], []
        hosts = set(report["stats"])
        for play in report["plays"]:
            for record in play["tasks"]:
                for host, result in record["hosts"].items():
                    hosts.add(host)
                    self._add(f"{host}: {record['task']['name']}", record["task"]["path"], result, directory)
        # Ansible's own counts, which include what `ignore_errors` or `rescue` kept out of the exit code.
        names = ("failures", "unreachable", "ignored", "rescued")
        counts = [report["stats"][host][name] for host in hosts for name in names]
        if not all(type(count) is int for count in counts):
            raise ValueError("a host without its result counts")
        self.failed = any(counts)

    def _add(self, address, path, result, directory):
        task = {"type": result["action"], "source": path.removeprefix(f"{directory}/")}
        if unchecked(result):
            self.unchecked.append(redaction.redacted(address))
        failed = bool(result.get("failed") or result.get("unreachable"))
        items = loop_items(result)
        parts = [(address, result, failed)]
        if items:
            # The callback drops a failed item's flag, but not its exception.
            parts = [
                (
                    f"{address} [{scrubbed(item.get('_ansible_item_label', index))}]",
                    item,
                    failed and "exception" in item,
                )
                for index, item in enumerate(items)
            ]
        for name, part, part_failed in parts:
            changed = bool(part.get("changed"))
            actions = ["failed"] if part_failed else ["update"] if changed else ["no-op"]
            entry = {"address": name, **task, "actions": actions}
            if part.get("skip_reason"):
                entry["skipped"] = True
            if changed and part.get("diff"):
                entry["diff"] = part["diff"]
            self.entries.append(scrubbed(entry))
            if part_failed:
                self._fail(name, part)
        if failed and not any(part_failed for *_, part_failed in parts):
            self._fail(address, result)

    def _fail(self, address, result):
        message = scrubbed(result.get("msg", "hidden by no_log"))
        self.failures.append(redaction.redacted(f"{address}: {message}"))


def run_failure(exit_code, details):
    """The scrubbed, shortened form of `details`; known secrets go before anything is cut."""
    details = [shorten(" ".join(redaction.redacted(detail).split()), 500) for detail in details[:3]]
    failure = ToolFailure(
        "; ".join([f"ansible-playbook failed (exit {exit_code}); effects require inspection", *details]),
        {"stage": "ansible", "exit_code": exit_code},
    )
    failure.detail = shorten(" | ".join(details), 1000) or None
    return failure


class MicrosoftAD(Adapter):
    @staticmethod
    def discover(directory):
        """A playbook and a static inventory, without anything that would run outside the pinned tool's rules."""
        require(
            sum((directory / name).is_file() for name in PLAYBOOKS) == 1,
            "an ansible.microsoft.ad stack needs either playbook.yml or site.yml",
        )
        require((directory / "inventory.yml").is_file(), "an ansible.microsoft.ad stack needs inventory.yml")
        for path in sorted(directory.rglob("*")):
            problem = forbidden(directory, path)
            require(
                problem is None,
                f"an ansible.microsoft.ad stack must not contain {problem}: {path.relative_to(directory)}",
            )
        return None

    def __init__(self, directory, scratch, env, plan_key=None, tokens=None):
        super().__init__(directory, scratch, env, plan_key, tokens)
        # None of these is an AD login: a playbook must not hold the job's OIDC capability or its GitHub token.
        require(
            tokens is None and {"ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_TOKEN"}.isdisjoint(self.env),
            "an ansible.microsoft.ad stack accepts only `env` logins; see docs/bootstrap.md#active-directory-logins",
        )
        # A relative path cannot reach a role or plugin beside the stack, which `discover` never checked.
        self.directory = Path(shutil.copytree(self.directory, self.scratch / "stack"))
        self.tool = self.scratch / "tool"
        self.inputs = self.scratch / "inputs.json"
        self.last_run: Run | None = None

    def set_inputs(self, values):
        """One variable holds all inputs: extra variables outrank reviewed ones, such as a host's address."""
        private_write(self.inputs, encoded({"project_inputs": literal(values)}))

    def initialize(self):
        # The installer gets none of the stack's logins.
        command(
            [
                "uv",
                "sync",
                "--project",
                str(TOOL),
                "--locked",
                "--no-build",
                "--no-config",
                "--quiet",
                "--python",
                sys.executable,
            ],
            self.scratch,
            process_environment(self.env) | {"UV_PROJECT_ENVIRONMENT": str(self.tool)},
        )
        install_collections(self.scratch / "collections")
        # Ansible reads the first configuration file it finds; an empty one leaves only the settings below.
        private_write(self.scratch / "ansible.cfg", b"")
        self.env.update(
            ANSIBLE_CONFIG=str(self.scratch / "ansible.cfg"),
            ANSIBLE_HOME=str(self.scratch / "home"),
            ANSIBLE_COLLECTIONS_PATH=str(self.scratch / "collections"),
            ANSIBLE_COLLECTIONS_SCAN_SYS_PATH="false",
            ANSIBLE_ROLES_PATH=str(self.directory / "roles"),
            ANSIBLE_STDOUT_CALLBACK="ansible.builtin.json",
            ANSIBLE_INVENTORY_ENABLED="ansible.builtin.yaml",
            ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED="true",
            ANSIBLE_HOST_PATTERN_MISMATCH="error",
        )

    def _play(self, *options):
        self.last_run = None
        playbook = next(name for name in PLAYBOOKS if (self.directory / name).is_file())
        arguments = [*options, "--inventory", "inventory.yml", "--extra-vars", f"@{self.inputs}", playbook]
        ran = command(
            [str(self.tool / "bin/ansible-playbook"), *arguments], self.directory, self.env, allowed=range(256)
        )
        try:
            self.last_run = run = Run(ran.stdout, self.directory)
        except (ValueError, LookupError, TypeError, AttributeError):
            errors = [
                line.removeprefix("[ERROR]: ")
                for line in ran.stderr.decode("utf-8", "replace").splitlines()
                if line.startswith("[ERROR]: ")
            ]
            raise run_failure(ran.returncode, errors or ["no readable result"]) from None
        if ran.returncode:
            raise run_failure(ran.returncode, run.failures)
        require(run.entries, "the playbook ran no task on any host")
        return run

    def preview(self):
        """Run the playbook in check mode. The record stands in for a plan, so that the approval covers it."""
        run = self._play("--check", "--diff")
        require(
            not run.failed,
            "a task failed in preview and was ignored or rescued: " + shorten("; ".join(run.failures), 1000),
        )
        require(
            not run.unchecked,
            "check mode skipped a task, or no_log hides whether it did, so its effect is unknown: "
            + shorten("; ".join(run.unchecked), 1000),
        )
        changes = [entry for entry in run.entries if entry["actions"] != ["no-op"]]
        unseen = sum("diff" not in entry for entry in changes)
        preview = {
            "status": "changes" if changes else "no_changes",
            # Without a state, a change in the directory and one in the source look the same.
            "drift_observed": False,
            "effects": {"resources": run.entries},
            "limitations": [ADVISORY]
            + ([f"{unseen} changes show no diff (no_log, or a module that reports none)."] if unseen else []),
        }
        private_write(self.plan, encoded(preview))
        return preview

    def apply(self):
        require(self.plan.is_file(), "apply requires an approved preview")
        self._play()

    def resources(self):
        """What each task of the last run did; the directory itself is the only record of what exists."""
        if self.last_run is None:
            raise ToolFailure("the last Ansible run left no readable result")
        return [{key: entry[key] for key in ("address", "type", "actions")} for entry in self.last_run.entries]
