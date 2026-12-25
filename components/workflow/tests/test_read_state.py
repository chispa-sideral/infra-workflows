"""The `read-state` action's script: which state it returns, and what it needs for that."""

from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow import sops, state_codec
from infra_workflow.contracts import Rejected
from infra_workflow.git_state import DEFAULT_STATE, GitState

SCRIPT = Path(__file__).resolve().parents[3] / ".github/actions/read-state/read.py"


def load():
    spec = spec_from_file_location("read_state", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class ReadStateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.action = load()
        remote = self.root / "remote"
        git = ["git", "-C", str(remote), "-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
        remote.mkdir()
        subprocess.run([*git, "init", "--bare", "--quiet"], check=True)
        tree = subprocess.check_output([*git, "mktree"], input=b"").decode().strip()
        commit = subprocess.check_output([*git, "commit-tree", tree, "-m", "Initialize"]).decode().strip()
        subprocess.run([*git, "update-ref", "refs/heads/state", commit], check=True)
        store = lambda path, *names, **_: GitState(  # noqa: E731
            path, *names, state_repository="org/infra-state", remote=str(remote)
        )
        self.enterContext(patch.object(self.action, "GitState", store))
        self.store = store(self.root / "writer", "123", "org/project")
        key = subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL, text=True)
        self.key = next(line for line in key.splitlines() if line.startswith("AGE-SECRET-KEY-"))
        self.recipient = subprocess.check_output(["age-keygen", "-y"], input=self.key, text=True).strip()
        self.sops = shutil.which("sops") or sops.binary(self.root / "tools")

    def read(self, **env):
        base = {"RUNNER_TEMP": str(self.root), "GITHUB_REPOSITORY_ID": "123", "GITHUB_REPOSITORY": "org/project"}
        grant = {"state_repository": "org/infra-state", "state_token": "token"}
        with patch.object(self.action.sops, "binary", return_value=self.sops) as binary:
            path, commit, blob = self.action.read(base | env, grant)
        return path and json.loads(path.read_text()), commit, blob, binary.called

    def state(self, serial):
        raw = {"version": 4, "serial": serial, "lineage": "l", "outputs": {}, "resources": []}
        return state_codec.encrypt_state(self.sops, json.dumps(raw).encode(), {}, [self.recipient])

    def test_a_key_reads_the_named_stack_and_without_one_nothing_is_decrypted(self):
        states = {DEFAULT_STATE: self.state(1), "app.enc.tfstate": self.state(2)}
        snapshot = self.store.publish(self.store.snapshot(), states)
        for stack, serial in [({}, 1), ({"INFRA_STACK": "default"}, 1), ({"INFRA_STACK": "app"}, 2)]:
            blob = snapshot.state(stack.get("INFRA_STACK", "default") + ".enc.tfstate")
            with self.subTest(stack=stack):
                state, commit, found, _ = self.read(INFRA_PROJECT_AGE_KEY=self.key, **stack)
                self.assertEqual((state["serial"], commit, found), (serial, snapshot.commit, blob))
                self.assertEqual(self.read(**stack), (None, snapshot.commit, blob, False))
        with self.assertRaisesRegex(Rejected, "invalid stack ID"):
            self.read(INFRA_STACK="../default")

    def test_absent_state_still_names_its_commit(self):
        # A repository whose stacks are all of another tool has no OpenTofu state at all.
        snapshot = self.store.publish(self.store.snapshot(), {"erp.sops.json": b"{}"})
        self.assertEqual(self.read(), (None, snapshot.commit, "", False))
        state, commit, blob, _ = self.read(INFRA_PROJECT_AGE_KEY=self.key)
        self.assertEqual((state["resources"], commit, blob), ([], snapshot.commit, ""))
