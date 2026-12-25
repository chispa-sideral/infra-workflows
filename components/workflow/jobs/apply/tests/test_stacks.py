"""The adapter contract: several stacks of stub tools through the real preview, approval and apply."""

from importlib import import_module
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow import execution, runtime, sops, state_codec
from infra_workflow.adapter import Adapter
from infra_workflow.config import TenantConfig
from infra_workflow.contracts import Rejected, encoded, require, sha256
from infra_workflow.git_state import GitState
from infra_workflow.opentofu import ToolFailure
from infra_workflow.review import effects_packet, packet
from infra_workflow.source import ADAPTERS, discover

apply = import_module("jobs.apply.scripts.apply")

OIDC = {
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://actions.example.invalid/token",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-request-bearer",
}
PROFILES = {
    "stub/one": {"env": {"STUB_TOKEN": "login-of-stack-one"}},
    "stub/two": {"oidc": {"STUB_TOKEN": "login-of-stack-two"}},
}
INPUTS = {"one": {"password": "input-of-stack-one"}, "two": {"password": "input-of-stack-two"}}
ISSUED = {
    name: {
        "url": "https://odoo.example.invalid",
        "database": "example",
        "login": name,
        "api_key": f"issued-key-of-{name}",
    }
    for name in ("one", "erp")
}
SECRETS = ["login-of-stack-one", "login-of-stack-two", "input-of-stack-one", "input-of-stack-two", "oidc-request"]


class Journal(Adapter):
    """Writes what it was given into its plan and a journal, as a tool with secrets in both would."""

    STATE = ".sops.json"
    runs: list[tuple[str, str, dict, dict]] = []

    def __init__(self, directory, scratch, env, plan_key=None, tokens=None):
        super().__init__(directory, scratch, env, plan_key, tokens)
        self.definition = json.loads((self.directory / "stub.json").read_bytes())
        if self.STATE:
            self.state_file = self.directory / "journal.json"

    @staticmethod
    def discover(directory):
        require((directory / "stub.json").is_file(), "stub.json is required")
        return None

    def record(self, event):
        self.runs.append((event, self.definition["name"], self.env, self.inputs))

    def set_inputs(self, values):
        self.inputs = values

    def initialize(self):
        # No earlier stack's plaintext is left beside this one's.
        others = [path.name for path in self.scratch.parent.parent.iterdir()]
        require(others == [self.scratch.parent.name], "another stack's files are still there")

    def preview(self):
        self.record("preview")
        self.plan.write_bytes(json.dumps({"apply": self.definition, "private": self.inputs}).encode())
        change = {"address": self.definition["name"], "actions": ["update"]}
        return {"status": "changes", "effects": {"resources": [change]}, "limitations": [], "drift_observed": False}

    def apply(self):
        self.record("apply")
        require(json.loads(self.plan.read_bytes())["apply"] == self.definition, "another plan")
        if self.state_file:
            entries = json.loads(self.state_file.read_bytes()) if self.state_file.is_file() else []
            self.state_file.write_text(json.dumps([*entries, self.definition["name"], self.inputs]))
        if self.definition.get("fails"):
            raise ToolFailure("stub apply failed")

    def resources(self):
        return [self.definition["name"]]


class Stateless(Journal):
    STATE = None


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class StackTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.remote = self.root / "remote"
        self.remote.mkdir()
        self.git("init", "--bare", "--quiet")
        self.git("update-ref", "refs/heads/state", self.git("commit-tree", self.git("mktree"), "-m", "Initialize"))
        keys = []
        for _ in range(2):
            raw = subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL, text=True)
            keys.append(next(line for line in raw.splitlines() if line.startswith("AGE-SECRET-KEY-")))
        self.state_key, self.project_key = keys
        self.sops = shutil.which("sops") or sops.binary(self.root / "tools")
        self.enterContext(patch("infra_workflow.execution.sops.binary", return_value=self.sops))
        self.enterContext(
            patch(
                "infra_workflow.execution.GitState",
                side_effect=lambda path, *names, **_: GitState(
                    path, *names, state_repository="org/infra-state", remote=str(self.remote)
                ),
            )
        )
        self.enterContext(patch.object(TenantConfig, "provider_payload", return_value=json.dumps(PROFILES).encode()))
        self.enterContext(patch.dict(ADAPTERS, {"journal": Journal, "stateless": Stateless, "odoo": Stateless}))
        self.enterContext(patch.object(Journal, "runs", []))
        self.boot = runtime.Bootstrap(
            state_repository="org/infra-state",
            config_commit="e" * 40,
            config_age_key="config-identity",
            reserved_audiences=("broker-audience",),
            state_age_key=self.state_key,
            state_identities=self.state_key,
            state_age_recipient=runtime.derive_age_recipient(self.state_key),
            saved_plans_master=runtime.derive_saved_plans_master(self.state_key),
        )
        self.config = TenantConfig("org/infra-state", "e" * 40, b"", "product/infra-workflows", None, "claude", "", {})
        self.env = OIDC | {
            "PATH": "/usr/bin",
            "INFRA_PROJECT_AGE_RECIPIENT": runtime.derive_age_recipient(self.project_key),
            "INFRA_STATE_TOKEN": "state-token",
            "INFRA_PROJECT_INPUTS": json.dumps(INPUTS),
        }
        self.turn = 0

    def git(self, *args):
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
        return subprocess.check_output(["git", "-C", str(self.remote), *identity, *args], input=b"").decode().strip()

    def prepared(self, *stacks, **definitions):
        """The approved source packet for stacks `(id, adapter)`, discovered from their files."""
        sources = {
            f"infra/{name}/stub.json": json.dumps({"name": name} | definitions.get(name, {})) for name, _ in stacks
        }
        consumer = self.root / f"consumer-{self.turn}"
        for name, body in sources.items():
            (consumer / name).parent.mkdir(parents=True)
            (consumer / name).write_text(body)
        signed = [
            {"id": name, "adapter": adapter, "path": f"infra/{name}"}
            | ({"providers": [f"stub/{name}"]} if f"stub/{name}" in PROFILES else {})
            | ({"odoo_user": 34} if adapter == "odoo" else {})
            for name, adapter in stacks
        ]
        identity = {
            **dict.fromkeys(["implementation_sha", "workflow_sha"], "b" * 40),
            **{"repository_id": "123", "source_sha": "a" * 40, "config_commit": "e" * 40},
            **{"workflow_repository": "product/infra-workflows", "state_repository": "org/infra-state"},
            **{"run_id": "1", "run_attempt": "1", "operation": "apply", "operation_id": "fixture"},
        }
        scope = {"github": {"repository": "org/project"}, "stacks": signed}
        return packet("source", identity, discover(consumer, signed), scope, sources)

    def preview(self, prepared):
        """The artifact directory the apply job downloads, and the review digest the scope gate approved."""
        self.turn += 1
        artifact = self.root / f"artifact-{self.turn}"
        artifact.mkdir()
        executor = execution.Executor(
            prepared, self.env, self.root / f"preview-{self.turn}", "preview", bootstrap=self.boot, config=self.config
        )
        document = encoded(executor.preview(artifact))
        for plan in (artifact / "plans").iterdir():
            plan.rename(artifact / plan.name)
        (artifact / "review.json").write_bytes(document)
        approved = effects_packet(prepared, json.loads(document), sha256(document))["preview"]["review_sha256"]
        return artifact, approved

    def apply(self, prepared, artifact, approved):
        plans, review = apply.reviewed_plans(artifact, prepared, "a" * 40, approved)
        self.executor = apply.Apply(
            prepared,
            self.env,
            Path(tempfile.mkdtemp(dir=self.root)) / "apply",
            "apply",
            bootstrap=self.boot,
            config=self.config,
        )
        self.receipt, self.recovery = {}, self.root / f"recovery-{self.turn}"
        return self.executor.apply(plans, review, self.receipt, self.recovery)

    def writer(self):
        return GitState(
            self.root / "writer", "123", "org/project", state_repository="org/infra-state", remote=str(self.remote)
        )

    def journal(self, name, key=None):
        store = self.executor.store
        return json.loads(sops.decrypt_recovery(self.sops, store.read(store.snapshot(), name), key or self.state_key))

    def assert_no_secret(self, data):
        for secret in SECRETS:
            self.assertNotIn(secret.encode(), data)

    def test_stacks_run_in_order_each_with_only_its_own_logins_and_inputs(self):
        prepared = self.prepared(("two", "journal"), ("one", "stateless"), ("three", "journal"))
        artifact, approved = self.preview(prepared)
        self.apply(prepared, artifact, approved)
        order = ["two", "one", "three"]
        self.assertEqual(
            [run[:2] for run in Journal.runs],
            [("preview", name) for name in order] + [("apply", name) for name in order],
        )
        for _, name, env, inputs in Journal.runs:
            with self.subTest(stack=name):
                login = {
                    "one": {"STUB_TOKEN": "login-of-stack-one"},
                    "two": {"STUB_TOKEN": "login-of-stack-two"} | OIDC,
                }
                self.assertEqual(env, {"PATH": "/usr/bin"} | login.get(name, {}))
                self.assertEqual(inputs, INPUTS.get(name, {}))
        # State goes to the stacks that keep it, readable by the job and by the project's own key.
        states = {name for name, _ in self.executor.store.snapshot().states}
        self.assertEqual(states, {"two.sops.json", "three.sops.json"})
        for key in (self.state_key, self.project_key):
            self.assertEqual(self.journal("two.sops.json", key), ["two", INPUTS["two"]])
        # Nothing that leaves the job shows a secret, and only this repository's state identity opens a plan.
        for path in artifact.iterdir():
            if path.is_file():
                self.assert_no_secret(path.read_bytes())
        self.assert_no_secret(encoded(self.receipt))
        self.assertEqual(
            state_codec.sops_recipients((artifact / "two.plan").read_bytes()), {self.boot.state_age_recipient}
        )
        # The next run starts from the published journal.
        artifact, approved = self.preview(prepared)
        self.apply(prepared, artifact, approved)
        self.assertEqual(self.journal("two.sops.json"), ["two", INPUTS["two"]] * 2)

    def test_each_stack_receives_the_login_issued_for_it_alone_and_no_file_that_leaves_the_job(self):
        prepared = self.prepared(("one", "odoo"), ("two", "journal"), ("erp", "odoo"))
        self.assertEqual(prepared["specification"]["stacks"][2]["odoo_user"], 34)
        self.env["INFRA_ISSUED"] = json.dumps({"erp": ISSUED["erp"]})
        with self.assertRaisesRegex(Rejected, "issued no login for this stack"):
            self.preview(prepared)
        self.env["INFRA_ISSUED"] = json.dumps(ISSUED)
        Journal.runs.clear()
        artifact, approved = self.preview(prepared)
        self.apply(prepared, artifact, approved)
        for _, name, env, _ in Journal.runs:
            with self.subTest(stack=name):
                held = {key: value for key, value in env.items() if key.startswith("ODOO_")}
                login = {"ODOO_URL": "https://odoo.example.invalid", "ODOO_DB": "example"}
                login |= {"ODOO_USER": name, "ODOO_PASSWORD": f"issued-key-of-{name}"}
                self.assertEqual(held, {} if name == "two" else login)
        for data in (*(path.read_bytes() for path in artifact.iterdir() if path.is_file()), encoded(self.receipt)):
            self.assertNotIn(b"issued-key", data)
        # The check on a verifier's evidence knows the key too.
        with self.assertRaisesRegex(Rejected, "private credential"):
            execution.reject_private_evidence(b"issued-key-of-erp", *self.executor.private_values)
        profiles = {"stub/one": {"env": {"ODOO_URL": "https://other.example.invalid"}}}
        with (
            patch.object(TenantConfig, "provider_payload", return_value=json.dumps(profiles).encode()),
            self.assertRaisesRegex(Rejected, "sets a variable of the login issued"),
        ):
            self.preview(self.prepared(("one", "odoo"), ("two", "journal")))

    def test_a_failure_publishes_what_ran_and_starts_nothing_after_it(self):
        prepared = self.prepared(("one", "journal"), ("two", "journal"), ("three", "journal"), two={"fails": True})
        artifact, approved = self.preview(prepared)
        Journal.runs.clear()
        with self.assertRaisesRegex(ToolFailure, "stub apply failed"):
            self.apply(prepared, artifact, approved)
        self.assertEqual([run[1] for run in Journal.runs], ["one", "two"])
        self.assertEqual(
            {name for name, _ in self.executor.store.snapshot().states}, {"one.sops.json", "two.sops.json"}
        )
        self.assertEqual(self.journal("two.sops.json"), ["two", INPUTS["two"]])
        self.assertEqual(
            [(stack["id"], stack["apply"], stack["readback"]) for stack in self.receipt["stacks"]],
            [("one", "succeeded", "succeeded"), ("two", "unknown", "succeeded"), ("three", "not_run", "not_run")],
        )
        self.assertEqual(self.receipt["state_setup"]["published_blobs"], self.executor.state_blobs())
        self.assertEqual(list(self.recovery.iterdir()), [])

    def test_a_refused_publication_keeps_that_stacks_recovery_and_stops(self):
        prepared = self.prepared(("one", "journal"), ("two", "journal"))
        artifact, approved = self.preview(prepared)
        refused = patch.object(GitState, "publish", side_effect=Rejected("could not publish encrypted state"))
        with refused, self.assertRaisesRegex(Rejected, "could not publish"):
            self.apply(prepared, artifact, approved)
        (kept,) = self.recovery.iterdir()
        self.assertEqual(kept.name, "one.sops.json")
        self.assertEqual(
            json.loads(sops.decrypt_recovery(self.sops, kept.read_bytes(), self.project_key)), ["one", INPUTS["one"]]
        )
        self.assertEqual(self.receipt["stacks"][1]["apply"], "not_run")

    def test_no_stack_starts_unless_every_plan_is_the_approved_one(self):
        prepared = self.prepared(("one", "journal"), ("two", "journal"))
        artifact, approved = self.preview(prepared)
        Journal.runs.clear()
        original = {name: (artifact / name).read_bytes() for name in ("one.plan", "two.plan", "review.json")}
        # Anyone can encrypt to the public recipient, so a well-formed plan is not yet an approved one.
        forged = sops.encrypt_recovery(self.sops, b'{"apply": {"name": "two"}}', [self.boot.state_age_recipient])
        review = json.loads(original["review.json"])
        review["stacks"][1]["preview"]["plan_sha256"] = sha256(forged)
        for name, changed in {
            "forged later plan": {"two.plan": forged},
            "forged plan and review": {"two.plan": forged, "review.json": encoded(review)},
            "swapped plans": {"one.plan": original["two.plan"], "two.plan": original["one.plan"]},
            "missing later plan": {"two.plan": None},
        }.items():
            for file, body in (original | changed).items():
                (artifact / file).write_bytes(body) if body is not None else (artifact / file).unlink()
            with self.subTest(name), self.assertRaisesRegex(Rejected, "differs from the"):
                self.apply(prepared, artifact, approved)
        self.assertEqual(Journal.runs, [])

    def test_an_empty_state_blob_is_damage_and_stops_before_any_stack(self):
        store = self.writer()
        store.publish(store.snapshot(), {"one.sops.json": b""})
        with self.assertRaisesRegex(Rejected, "could not decrypt"):
            self.preview(self.prepared(("one", "journal"), ("two", "journal")))
        self.assertEqual(Journal.runs, [])

    def test_no_stack_starts_beside_files_an_earlier_one_left(self):
        prepared = self.prepared(("one", "journal"), ("two", "journal"))
        with (
            patch.object(execution.shutil, "rmtree"),
            self.assertRaisesRegex(Rejected, "files could not be removed"),
        ):
            self.preview(prepared)
        self.assertEqual([run[1] for run in Journal.runs], ["one"])

    def test_an_export_name_hides_no_output_of_a_tool_that_cannot_export(self):
        prepared = self.prepared(("one", "journal"))
        prepared["approved_scope"]["exports"] = {"endpoint": []}
        self.env["INFRA_PROJECT_INPUTS"] = ""
        artifact, approved = self.preview(prepared)
        with patch.object(Journal, "outputs", return_value={"endpoint": "public"}, create=True):
            results, _ = self.apply(prepared, artifact, approved)
        self.assertEqual(results, {"one": {"endpoint": "public"}})

    def test_state_that_changed_since_the_review_stops_every_stack(self):
        prepared = self.prepared(("one", "journal"), ("two", "journal"))
        stale = self.preview(prepared)
        self.apply(prepared, *self.preview(prepared))
        Journal.runs.clear()
        with self.assertRaisesRegex(Rejected, "differs from the reviewed snapshot"):
            self.apply(prepared, *stale)
        self.assertEqual(Journal.runs, [])

    def test_state_of_an_undeclared_stack_is_refused(self):
        prepared = self.prepared(("one", "journal"), ("two", "journal"))
        self.apply(prepared, *self.preview(prepared))
        for stacks in [[("one", "journal")], [("one", "journal"), ("renamed", "journal")]]:
            self.env["INFRA_PROJECT_INPUTS"] = ""
            with self.subTest(stacks=stacks), self.assertRaisesRegex(Rejected, r"existing state: two\.sops\.json"):
                self.preview(self.prepared(*stacks))

    def test_a_stub_stack_leaves_exports_and_their_pending_marker_alone(self):
        store = self.writer()
        path = "outputs/123/key.sops.json"
        store.publish(store.snapshot(), {}, outputs={path: b"exported"}, exports_pending=True)
        prepared = self.prepared(("one", "journal"), ("two", "journal"), two={"fails": True})
        with self.assertRaises(ToolFailure):
            self.apply(prepared, *self.preview(prepared))
        snapshot = store.snapshot()
        self.assertEqual(store.read_blob(dict(snapshot.outputs)[path]), b"exported")
        self.assertTrue(snapshot.exports_pending)

    def test_project_inputs_must_name_declared_stacks_and_the_refusal_quotes_nothing(self):
        prepared = self.prepared(("one", "journal"))
        for value in [
            '{"secret-value": "x"}',
            '{"one": "secret-value"}',
            '{"two": {}}',
            '["secret-value"]',
            "secret-value",
        ]:
            self.env["INFRA_PROJECT_INPUTS"] = value
            with self.subTest(value=value), self.assertRaises(Rejected) as refusal:
                self.preview(prepared)
            self.assertIn("project-inputs must map declared stack IDs", str(refusal.exception))
            self.assertNotIn("secret-value", str(refusal.exception))
