"""One Git state repository per trust domain: protected `main` config and orphan `state` branch."""

from base64 import b64encode
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess

from .contracts import require

BRANCH = "refs/heads/state"
CONFIG_BRANCH = "refs/heads/main"
OID = re.compile(r"[0-9a-f]{40}")
REPO_PATTERN = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+")
# A stack's state is named `<stack ID><adapter suffix>`.
STATE_NAME_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\.(?:enc\.tfstate|sops\.json)")
# The one state a repository had before it could declare several; it keeps its path.
DEFAULT_STATE = "default.enc.tfstate"
OUTPUT_NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,127}\.sops\.json")


def remote_url(state_repository):
    require(
        isinstance(state_repository, str)
        and REPO_PATTERN.fullmatch(state_repository)
        and state_repository.split("/", 1)[1] not in {".", ".."},
        "invalid state repository",
    )
    return f"https://github.com/{state_repository}.git"


@dataclass(frozen=True)
class Snapshot:
    commit: str
    states: tuple[tuple[str, str], ...]
    default_path: str
    outputs: tuple[tuple[str, str], ...] = ()
    exports_pending: bool = False

    def state(self, name):
        """The blob of one stack's state, empty when it has none."""
        return dict(self.states).get(name, "")

    @property
    def blob(self):
        return self.state(DEFAULT_STATE)


def private_write(path, contents):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(contents)


class GitState:
    def __init__(self, workspace, repository_id, repository, *, state_repository, token=None, remote=None):
        require(re.fullmatch(r"[1-9][0-9]*", repository_id), "invalid state repository ID")
        require(re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", repository), "invalid state repository")
        expected_remote = remote_url(state_repository)
        actual_remote = expected_remote if remote is None else remote
        self.state_repository = state_repository
        self.prefix = f"state/{repository_id}-"
        self.path = self.prefix + repository.replace("/", "-").lower() + ".enc.tfstate"
        # A directory: repository names may contain dots, so a stack ID after the name would be ambiguous.
        self.states_prefix = f"state/{repository_id}/"
        self.outputs_prefix = f"outputs/{repository_id}/"
        self.pending_exports_path = self.outputs_prefix + ".pending"
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(mode=0o700)
        self.env = {
            "PATH": os.environ["PATH"],
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_COUNT": "0",
        }
        if token is not None:
            require(
                actual_remote == expected_remote and token.strip() and "\n" not in token, "invalid Git state credential"
            )
            auth = b64encode(("x-access-token:" + token.strip()).encode()).decode()
            self.env.update(
                GIT_CONFIG_COUNT="2",
                GIT_CONFIG_KEY_0="http.https://github.com/.extraHeader",
                GIT_CONFIG_VALUE_0="Authorization: Basic " + auth,
                GIT_CONFIG_KEY_1="http.followRedirects",
                GIT_CONFIG_VALUE_1="false",
            )
        self.git("init", "--quiet")
        self.git("remote", "add", "origin", actual_remote)

    def git(self, *args, data=None, can_fail=False):
        result = subprocess.run(
            ["git", *args], cwd=self.workspace, env=self.env, input=data, capture_output=True, timeout=90
        )
        if can_fail:
            return result.returncode == 0
        require(result.returncode == 0, f"Git state {args[0]} failed")
        return result.stdout

    def _fetch_branch(self, branch, commit=""):
        require(not commit or OID.fullmatch(commit), "invalid Git commit")
        self.git("fetch", "--quiet", "--depth=1", "origin", branch)
        selected = self.git("rev-parse", "FETCH_HEAD").decode().strip()
        if commit and commit != selected:
            shallow = self.git("rev-parse", "--is-shallow-repository").strip() == b"true"
            options = ["--unshallow"] if shallow else []
            self.git("fetch", "--quiet", *options, "origin", branch)
            require(
                self.git("merge-base", "--is-ancestor", commit, "FETCH_HEAD", can_fail=True),
                "requested commit is outside the branch history",
            )
            selected = commit
        return selected

    def read_config(self, commit=""):
        """Fetch `config/` blobs from the protected `main` branch (at tip or pinned commit)."""
        selected = self._fetch_branch(CONFIG_BRANCH, commit)
        files = {}
        for entry in self.git("ls-tree", "-rz", selected, "--", "config/").split(b"\0"):
            if not entry:
                continue
            fields, path = entry.decode().split("\t", 1)
            rel = path.removeprefix("config/")
            if "/" in rel:
                continue
            mode, kind, blob = fields.split()
            require(mode == "100644" and kind == "blob" and OID.fullmatch(blob), "invalid Git config entry")
            size = int(self.git("cat-file", "-s", blob).decode().strip())
            require(0 <= size <= 131072, "Git config file exceeds size limit")
            files[rel] = self.git("cat-file", "blob", blob)
        return selected, files

    def _validate_output_path(self, path):
        require(
            isinstance(path, str)
            and path.startswith(self.outputs_prefix)
            and bool(OUTPUT_NAME_PATTERN.fullmatch(path.removeprefix(self.outputs_prefix))),
            "invalid Git output path",
        )
        return path

    def _state_path(self, name):
        require(isinstance(name, str) and bool(STATE_NAME_PATTERN.fullmatch(name)), "invalid Git state name")
        return self.path if name == DEFAULT_STATE else self.states_prefix + name

    def snapshot(self, commit=""):
        selected = self._fetch_branch(BRANCH, commit)
        states, default_path = {}, self.path
        for entry in self.git("ls-tree", "-rz", selected, "--", "state/").split(b"\0"):
            if not entry:
                continue
            fields, path = entry.decode().split("\t", 1)
            if (
                path.startswith(self.prefix)
                and path.endswith(".enc.tfstate")
                and "/" not in path.removeprefix("state/")
            ):
                name, default_path = DEFAULT_STATE, path
            elif path.startswith(self.states_prefix):
                name = path.removeprefix(self.states_prefix)
                require(self._state_path(name) == path, "invalid Git state path")
            else:
                continue
            mode, kind, blob = fields.split()
            require(mode == "100644" and kind == "blob" and OID.fullmatch(blob), "invalid Git state entry")
            require(name not in states, "multiple state files use the same repository ID")
            states[name] = blob
        output_entries = []
        exports_pending = False
        for entry in self.git("ls-tree", "-rz", selected, "--", self.outputs_prefix).split(b"\0"):
            if not entry:
                continue
            fields, output_path = entry.decode().split("\t", 1)
            mode, kind, output_blob = fields.split()
            require(mode == "100644" and kind == "blob" and OID.fullmatch(output_blob), "invalid Git output entry")
            if output_path == self.pending_exports_path:
                exports_pending = True
                continue
            self._validate_output_path(output_path)
            output_entries.append((output_path, output_blob))
        output_entries.sort()
        return Snapshot(selected, tuple(sorted(states.items())), default_path, tuple(output_entries), exports_pending)

    def read(self, snapshot, name=DEFAULT_STATE):
        blob = snapshot.state(name)
        return self.git("cat-file", "blob", blob) if blob else None

    def read_blob(self, blob):
        require(isinstance(blob, str) and bool(OID.fullmatch(blob)), "invalid Git blob")
        return self.git("cat-file", "blob", blob)

    def _stage_commit(self, current, state_updates, output_updates, removals, pending_blob):
        self.git("read-tree", current.commit)
        for name, blob in state_updates.items():
            if name == DEFAULT_STATE and current.blob and current.default_path != self.path:
                self.git("update-index", "--force-remove", "--", current.default_path)
            self.git("update-index", "--add", "--cacheinfo", "100644", blob, self._state_path(name))
        for output_path in removals:
            if output_path not in output_updates:
                self.git("update-index", "--force-remove", "--", output_path)
        for output_path, output_blob in sorted(output_updates.items()):
            self.git("update-index", "--add", "--cacheinfo", "100644", output_blob, output_path)
        if pending_blob is not None:
            self.git("update-index", "--add", "--cacheinfo", "100644", pending_blob, self.pending_exports_path)
        elif current.exports_pending:
            self.git("update-index", "--force-remove", "--", self.pending_exports_path)
        tree = self.git("write-tree").decode().strip()
        message = "Store " + (", ".join(map(self._state_path, state_updates)) or self.outputs_prefix.rstrip("/"))
        return (
            self.git(
                "-c",
                "user.name=infra-workflows",
                "-c",
                "user.email=infra-workflows@users.noreply.github.com",
                "commit-tree",
                tree,
                "-p",
                current.commit,
                "-m",
                message,
            )
            .decode()
            .strip()
        )

    def publish(self, expected, states, *, outputs=None, remove_outputs=(), exports_pending=False):
        """Store `states`, encrypted bytes by state name, on top of the `expected` snapshot.

        Retry only branch advances that leave every state and output of the consumer unchanged.
        """
        state_updates = {}
        for name, body in states.items():
            self._state_path(name)
            state_updates[name] = self.git("hash-object", "-w", "--stdin", data=body).decode().strip()
        output_updates = {
            self._validate_output_path(output_path): self.git("hash-object", "-w", "--stdin", data=body)
            .decode()
            .strip()
            for output_path, body in (outputs or {}).items()
        }
        removals = [self._validate_output_path(output_path) for output_path in remove_outputs]
        pending_blob = self.git("hash-object", "-w", "--stdin", data=b"").decode().strip() if exports_pending else None
        final_states = tuple(sorted((dict(expected.states) | state_updates).items()))
        target_path = self.path if DEFAULT_STATE in state_updates else expected.default_path
        desired_outputs = {k: v for k, v in expected.outputs if k not in removals} | output_updates
        final_outputs = tuple(sorted(desired_outputs.items()))
        for _ in range(4):
            current = self.snapshot()
            if (
                current.states == final_states
                and current.default_path == target_path
                and current.outputs == final_outputs
                and current.exports_pending == exports_pending
            ):
                return current
            require(
                current.states == expected.states
                and current.outputs == expected.outputs
                and current.exports_pending == expected.exports_pending,
                "consumer state changed while publishing",
            )
            commit = self._stage_commit(current, state_updates, output_updates, removals, pending_blob)
            if self.git("push", "--quiet", "origin", commit + ":" + BRANCH, can_fail=True):
                return Snapshot(commit, final_states, target_path, final_outputs, exports_pending)
        require(False, "could not publish encrypted state")
