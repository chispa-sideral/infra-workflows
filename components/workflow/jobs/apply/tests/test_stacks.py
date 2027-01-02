"""The adapter contract: several stacks of stub tools through the real preview, approval and apply."""

from dataclasses import replace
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

    def set_ephemeral_inputs(self, values):
        self.inputs = self.inputs | values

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


class Exporter(Journal):
    """Keeps the outputs its definition lists in its state, as OpenTofu does."""

    EXPORTS = True

    def preview(self, exports=()):
        del exports
        preview = super().preview()
        outputs = {name: {"actions": ["no-op"]} for name in self.definition["outputs"]}
        return preview | {"effects": preview["effects"] | {"outputs": outputs}}

    def apply(self):
        self.record("apply")
        assert self.state_file is not None
        outputs = {name: {"value": "output", "sensitive": True} for name in self.definition["outputs"]}
        self.state_file.write_text(json.dumps({"outputs": outputs}))
        if self.definition.get("fails"):
            raise ToolFailure("stub apply failed")


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class StackTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.remote = self.root / "remote"
        self.remote.mkdir()
        self.git("init", "--bare", "--quiet")
        self.git("update-ref", "refs/heads/state", self.git("commit-tree", self.git("mktree"), "-m", "Initialize"))
        self.state_key, self.project_key = self.identity(), self.identity()
        self.runtime_keys: dict[str, dict[str, int]] = {}
        self.exports: dict[str, list[str]] = {}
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
        stubs = {"journal": Journal, "stateless": Stateless, "odoo": Stateless, "exporter": Exporter}
        self.enterContext(patch.dict(ADAPTERS, stubs))
        self.enterContext(patch.object(apply.broker_client, "managed", return_value="broker"))
        self.enterContext(patch.object(apply.broker_client, "runtime_keys", side_effect=self.mint))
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

    @staticmethod
    def identity():
        raw = subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL, text=True)
        return next(line for line in raw.splitlines() if line.startswith("AGE-SECRET-KEY-"))

    def mint(self, broker, env, names, source_sha):
        """The broker's answer; the request joins the record of what the stacks ran."""
        self.assertEqual((broker, env, source_sha), ("broker", self.env, "a" * 40))
        Journal.runs.append(("ask", ",".join(names), {}, {}))
        return {name: f"runtime-key-{len(Journal.runs)}-of-{name}" for name in names}

    def asked(self):
        return [run[1] for run in Journal.runs if run[0] == "ask"]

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
            | ({"runtime_keys": self.runtime_keys[name]} if name in self.runtime_keys else {})
            for name, adapter in stacks
        ]
        identity = {
            **dict.fromkeys(["implementation_sha", "workflow_sha"], "b" * 40),
            **{"repository_id": "123", "source_sha": "a" * 40, "config_commit": "e" * 40},
            **{"workflow_repository": "product/infra-workflows", "state_repository": "org/infra-state"},
            **{"run_id": "1", "run_attempt": "1", "operation": "apply", "operation_id": "fixture"},
        }
        scope = {"github": {"repository": "org/project"}, "stacks": signed, "exports": self.exports}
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
        with self.assertRaisesRegex(Rejected, "issued no login for one"):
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

    def opentofu(self, **changes):
        """The approved packet of one `opentofu` stack, run by a stub, with a Cloudflare token issued for the job."""
        self.env["INFRA_ISSUED"] = json.dumps({"cloudflare/cloudflare": {"api_token": "issued-cloudflare-token"}})
        self.env["INFRA_PROJECT_INPUTS"] = ""
        prepared = self.prepared(("edge", "journal"))
        providers = ["cloudflare/cloudflare", "example/dns", "example/keyless"]
        prepared["specification"]["stacks"][0] |= {"adapter": "opentofu", "providers": providers} | changes
        return prepared

    def opted_in(self, **phases):
        self.config = replace(self.config, issued_logins={name: ("cloudflare/cloudflare",) for name in phases})

    def test_an_issued_token_replaces_the_shared_login_of_its_provider_in_the_phases_the_tenant_opted_in_to(self):
        shared = {
            "cloudflare/cloudflare": {"env": {"CLOUDFLARE_API_TOKEN": "static-cloudflare-token"}},
            "example/dns": {"env": {"DNS_TOKEN": "shared-dns-token"}},
        }
        payload = patch.object(TenantConfig, "provider_payload", return_value=json.dumps(shared).encode())
        login = {"PATH": "/usr/bin", "DNS_TOKEN": "shared-dns-token"}
        issued, static = ({"CLOUDFLARE_API_TOKEN": f"{kind}-cloudflare-token"} for kind in ("issued", "static"))
        with patch.dict(ADAPTERS, {"opentofu": Journal}), payload:
            prepared = self.opentofu()
            for phases, previewed, applied in (
                ({}, static, static),
                ({"preview": True}, issued, static),
                ({"preview": True, "apply": True}, issued, issued),
            ):
                self.opted_in(**phases)
                Journal.runs.clear()
                with self.subTest(phases=phases):
                    self.apply(prepared, *self.preview(prepared))
                    self.assertEqual([run[2] for run in Journal.runs], [login | previewed, login | applied])
            # Nothing stands in for a token that did not come, the shared login least of all.
            self.env["INFRA_ISSUED"] = ""
            Journal.runs.clear()
            with self.assertRaisesRegex(Rejected, "issued no login for cloudflare/cloudflare"):
                self.preview(prepared)
            self.assertEqual(Journal.runs, [])
            # A tool of another adapter that lists the same key keeps the shared login.
            self.opted_in(preview=True)
            prepared["specification"]["stacks"][0]["adapter"] = "journal"
            self.preview(prepared)
            self.assertEqual(Journal.runs[-1][2], login | static)

    def test_another_tenants_token_is_an_input_of_the_stack_that_declares_it_and_of_nothing_else(self):
        theirs = {"tenant_logins": ["777/cloudflare/cloudflare"], "providers": ["cloudflare/cloudflare"]}
        with patch.dict(ADAPTERS, {"opentofu": Journal}):
            prepared = self.opentofu(**theirs)
            prepared["specification"]["stacks"].append(self.prepared(("one", "journal"))["specification"]["stacks"][0])
            prepared["sources"] |= {"infra/one/stub.json": json.dumps({"name": "one"})}
            self.env["INFRA_PROJECT_INPUTS"] = json.dumps({"edge": {"region": "input-of-edge"}})
            with self.assertRaisesRegex(Rejected, "issued no login for 777/cloudflare/cloudflare"):
                self.preview(prepared)
            self.env["INFRA_ISSUED"] = json.dumps({"777/cloudflare/cloudflare": {"api_token": "token-of-tenant-777"}})
            Journal.runs.clear()
            artifact, approved = self.preview(prepared)
            self.apply(prepared, artifact, approved)
            received = {"region": "input-of-edge", "cloudflare_api_token_777": "token-of-tenant-777"}
            for _, name, env, inputs in Journal.runs:
                with self.subTest(stack=name):
                    self.assertEqual(inputs, received if name == "edge" else {})
                    self.assertNotIn("token-of-tenant-777", str(env))
            # A consumer's verifier is handed the provider credentials; its evidence is checked for the token.
            self.assertNotIn("token-of-tenant-777", str(self.executor.provider_credentials))
            with self.assertRaisesRegex(Rejected, "private credential"):
                execution.reject_private_evidence(b"token-of-tenant-777", *self.executor.private_values)
            for path in (path for path in artifact.iterdir() if path.is_file()):
                self.assertNotIn(b"token-of-tenant-777", path.read_bytes())
            self.assertNotIn(b"token-of-tenant-777", encoded(self.receipt))
            self.env["INFRA_PROJECT_INPUTS"] = json.dumps({"edge": {"cloudflare_api_token_777": "another"}})
            Journal.runs.clear()
            with self.assertRaisesRegex(Rejected, "project-inputs sets a variable"):
                self.preview(prepared)
            self.assertEqual(Journal.runs, [])

    def runtime_key(self, user=57):
        """Declare one runtime key for the application whose new identity this returns."""
        application = self.identity()
        self.runtime_keys = {"erp": {"app": user}}
        self.exports = {"app": [runtime.derive_age_recipient(application)]}
        self.env |= {"INFRA_ISSUED": json.dumps(ISSUED), "INFRA_PROJECT_INPUTS": ""}
        return application

    def exported(self, name, key):
        """The value in an export file as the holder of `key` reads it."""
        store = self.executor.store
        ciphertext = store.read_blob(dict(store.snapshot().outputs)[f"outputs/123/{name}.sops.json"])
        return json.loads(sops.decrypt_recovery(self.sops, ciphertext, key))

    def test_a_runtime_key_is_reviewed_then_delivered_before_any_stack_runs_and_then_left_alone(self):
        application = self.runtime_key()
        prepared = self.prepared(("two", "journal"), ("erp", "odoo"))
        artifact, approved = self.preview(prepared)
        # The review names the user and who can decrypt the key. A preview asks for none.
        effects = json.loads((artifact / "review.json").read_bytes())["stacks"][1]["preview"]["effects"]
        self.assertEqual(
            effects["resources"][1:],
            [
                {
                    "address": "runtime_keys.app",
                    "type": "runtime_key",
                    "actions": ["create"],
                    "after": {"user": 57, "recipients": self.exports["app"]},
                }
            ],
        )
        self.assertEqual(self.asked(), [])
        Journal.runs.clear()
        self.apply(prepared, artifact, approved)
        self.assertEqual([run[:2] for run in Journal.runs], [("ask", "app"), ("apply", "two"), ("apply", "erp")])
        key = "runtime-key-1-of-app"
        self.assertEqual(self.exported("app", application), key)
        with self.assertRaisesRegex(Rejected, "could not decrypt"):
            self.exported("app", self.state_key)
        self.assertNotIn(key, json.dumps([self.receipt, *Journal.runs]))
        with self.assertRaisesRegex(Rejected, "private credential"):
            execution.reject_private_evidence(key.encode(), *self.executor.private_values)

        # Neither another run nor another user under the same name replaces it.
        for user in (57, 58):
            self.runtime_keys = {"erp": {"app": user}}
            prepared = self.prepared(("two", "journal"), ("erp", "odoo"))
            artifact, approved = self.preview(prepared)
            self.assertNotIn(b"runtime_key", (artifact / "review.json").read_bytes())
            Journal.runs.clear()
            self.apply(prepared, artifact, approved)
            # The request is made all the same, so that no stack's code can make it.
            self.assertEqual(Journal.runs[0][:2], ("ask", ""))
            self.assertEqual(self.exported("app", application), key)

        other = self.runtime_key()
        prepared = self.prepared(("two", "journal"), ("erp", "odoo"))
        self.apply(prepared, *self.preview(prepared))
        self.assertRegex(self.exported("app", other), "of-app$")
        with self.assertRaisesRegex(Rejected, "could not decrypt"):
            self.exported("app", application)

    def test_a_runtime_key_that_became_due_after_the_review_is_not_minted(self):
        self.runtime_key()
        prepared = self.prepared(("erp", "odoo"))
        self.apply(prepared, *self.preview(prepared))
        reviewed = self.preview(prepared)
        store = self.writer()
        store.publish(store.snapshot(), {}, remove_outputs=["outputs/123/app.sops.json"])
        Journal.runs.clear()
        with self.assertRaisesRegex(Rejected, "the review did not show"):
            self.apply(prepared, *reviewed)
        self.assertEqual(Journal.runs, [])

    def test_runtime_keys_and_the_exports_of_another_stack_leave_each_other_alone(self):
        application = self.runtime_key()
        self.exports["out"] = []
        stacks = ("tf", "exporter"), ("erp", "odoo")
        prepared = self.prepared(*stacks, tf={"outputs": ["out"]})
        self.apply(prepared, *self.preview(prepared))
        # The exporting stack removes files nothing declares, and this is none of them.
        self.assertRegex(self.exported("app", application), "of-app$")
        self.assertEqual(self.exported("out", self.state_key), "output")

        # Its marker of exports still to be written outlives a delivery, and never replaces a key.
        store = self.writer()
        store.publish(store.snapshot(), {}, exports_pending=True)
        application = self.runtime_key()
        self.exports["out"] = []
        failing = self.prepared(*stacks, tf={"outputs": ["out"], "fails": True})
        with self.assertRaises(ToolFailure):
            self.apply(failing, *self.preview(failing))
        key = self.exported("app", application)
        self.assertTrue(store.snapshot().exports_pending)
        prepared = self.prepared(*stacks, tf={"outputs": ["out"]})
        self.apply(prepared, *self.preview(prepared))
        self.assertFalse(store.snapshot().exports_pending)
        self.assertEqual((self.asked()[-1], self.exported("app", application)), ("", key))

        with self.assertRaisesRegex(Rejected, "name of an OpenTofu output"):
            self.preview(self.prepared(*stacks, tf={"outputs": ["app"]}))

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
