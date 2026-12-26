"""Exercise the offline re-encryption command with real age identities and SOPS."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from infra_workflow import reencrypt, sops, state_codec as codec
from infra_workflow.contracts import Rejected

STATE = {
    "version": 4,
    "lineage": "lineage",
    "serial": 9,
    "outputs": {"key": {"sensitive": True, "value": "private-output"}},
    "resources": [
        {
            "mode": "managed",
            "type": "terraform_data",
            "name": "x",
            "instances": [
                {
                    "attributes": {
                        "label": "public-label",
                        "secret": ["private-value", 123456789012345678901234567890],
                    },
                    "private": "opaque-private",
                }
            ],
        }
    ],
}
VIEW = {
    "values": {
        "root_module": {
            "resources": [
                {
                    "mode": "managed",
                    "type": "terraform_data",
                    "name": "x",
                    "values": STATE["resources"][0]["instances"][0]["attributes"],
                    "sensitive_values": {"secret": True},
                }
            ]
        }
    }
}
PRIVATE = ("private-output", "private-value", "opaque-private", "123456789012345678901234567890", "AGE-SECRET-KEY-")


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class ReencryptTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.area = Path(area.name)
        self.executable = shutil.which("sops") or str(sops.binary(self.area / "bin"))
        path = mock.patch.dict(os.environ, PATH=f"{Path(self.executable).parent}{os.pathsep}{os.environ['PATH']}")
        path.start()
        self.addCleanup(path.stop)
        self.keys = {name: self.identity(name) for name in ("old", "recovery", "new", "project")}
        self.work = self.area / "work"
        self.work.mkdir()
        self.snapshot = self.work / "snapshot.enc.tfstate"
        self.snapshot.write_bytes(
            codec.encrypt_state(self.executable, codec.encode(STATE), VIEW, self.recipients("old", "recovery"))
        )
        self.output = self.work / "new.enc.tfstate"

    def identity(self, name):
        path = self.area / f"{name}.agekey"
        subprocess.run(["age-keygen", "-o", str(path)], check=True, capture_output=True)
        return path, subprocess.check_output(["age-keygen", "-y", str(path)], text=True).strip()

    def recipients(self, *names):
        return [self.keys[name][1] for name in names]

    def run_command(self, recipients, *, identity="recovery", verify=None, snapshot=None):
        argv = [str(snapshot or self.snapshot), "--identity", str(self.keys[identity][0]), "--output", str(self.output)]
        for recipient in recipients:
            argv += ["--recipient", recipient]
        if verify:
            argv += ["--verify-identity", str(self.keys[verify][0])]
        printed = io.StringIO()
        with redirect_stdout(printed), redirect_stderr(printed):
            try:
                status = reencrypt.main(argv)
            except SystemExit as stopped:
                status = stopped.code
        for private in PRIVATE:
            self.assertNotIn(private, printed.getvalue())
        return status, printed.getvalue()

    def decrypt(self, name):
        return codec.load(
            codec.decrypt_state(self.executable, self.output.read_bytes(), self.keys[name][0].read_text())
        )

    def test_moves_a_snapshot_to_new_recipients(self):
        self.output.write_text("previous contents")
        self.output.chmod(0o644)
        targets = self.recipients("new", "recovery", "project")
        status, printed = self.run_command(targets, verify="new")
        self.assertEqual(status, 0, printed)

        for name in ("new", "recovery", "project"):
            self.assertEqual(self.decrypt(name), STATE)
        with self.assertRaisesRegex(Rejected, "SOPS state decrypt failed"):
            self.decrypt("old")

        encrypted = self.output.read_bytes()
        self.assertEqual(codec.sops_recipients(encrypted), set(targets))
        for private in PRIVATE:
            self.assertNotIn(private.encode(), encrypted)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual({path.name for path in self.work.iterdir()}, {self.snapshot.name, self.output.name})

        before, after = codec.load(self.snapshot.read_bytes()), codec.load(encrypted)
        self.assertEqual(before.keys(), after.keys())
        self.assertEqual(before["sops"].keys(), after["sops"].keys())
        for state in (before, after):
            del state["sops"]
            for path in state["encrypted_paths"]:
                container, key = codec.slot(state, path)
                self.assertTrue(container[key].startswith("ENC["))
                container[key] = None
        self.assertEqual(before, after)

    def test_moves_a_snapshot_that_is_encrypted_whole(self):
        journal = b'[{"externalId": "example.private-value", "state": "complete"}]\n'
        snapshot = self.work / "erp.sops.json"
        snapshot.write_bytes(sops.encrypt_recovery(self.executable, journal, self.recipients("old", "recovery")))
        targets = self.recipients("new", "recovery")
        status, printed = self.run_command(targets, verify="new", snapshot=snapshot)
        self.assertEqual(status, 0, printed)
        encrypted = self.output.read_bytes()
        self.assertEqual(codec.sops_recipients(encrypted), set(targets))
        self.assertNotIn(b"private-value", encrypted)
        for name in ("new", "recovery"):
            self.assertEqual(sops.decrypt_recovery(self.executable, encrypted, self.keys[name][0].read_text()), journal)
        for options in ({"identity": "project"}, {"verify": "project"}):
            with self.subTest(options):
                status, printed = self.run_command(targets, snapshot=snapshot, **options)
                self.assertEqual(status, 1)
                self.assertIn("could not decrypt SOPS document", printed)
                self.assertEqual(self.output.read_bytes(), encrypted)

    def test_rejections_leave_the_output_alone(self):
        new = self.recipients("new")
        original = self.snapshot.read_bytes()
        plaintext, foreign = codec.encode(STATE), codec.load(original)
        foreign["encrypted_paths"].append(["resources", 7, "name"])
        inputs = {
            "not JSON": b"private-value",
            "not an object": b"[]",
            "native state": plaintext,
            "changed readable part": original.replace(b"public-label", b"other-label"),
            "path outside the state": codec.encode(foreign),
        }
        cases: dict[str, tuple[list, dict]] = {
            "no recipient": ([], {}),
            "empty recipient": ([""], {}),
            "duplicate recipient": (new * 2, {}),
            "four recipients": (self.recipients("old", "recovery", "new", "project"), {}),
            "private key as recipient": ([self.keys["new"][0].read_text().split()[-1]], {}),
            "bad checksum": ([new[0][:-1] + ("q" if new[0][-1] != "q" else "p")], {}),
            "identity that cannot decrypt": (new, {"identity": "project"}),
            "verification identity that is not a recipient": (new, {"verify": "project"}),
            "missing snapshot": (new, {"snapshot": self.work / "missing"}),
        }
        for number, (name, contents) in enumerate(inputs.items()):
            path = self.area / f"input-{number}"
            path.write_bytes(contents)
            cases[name] = (new, {"snapshot": path})
        self.output.write_text("previous contents")
        for name, (recipients, options) in cases.items():
            with self.subTest(name):
                status, printed = self.run_command(recipients, **options)
                self.assertNotEqual(status, 0)
                self.assertIn("error: ", printed)
                self.assertEqual(self.output.read_text(), "previous contents")
                self.assertEqual({path.name for path in self.work.iterdir()}, {self.snapshot.name, self.output.name})

    def test_misplaced_private_key_is_not_repeated(self):
        key = self.keys["new"][0].read_text().split()[-1]
        valid = [str(self.snapshot), "--recipient", *self.recipients("new"), "--output", str(self.output)]
        before = set(self.work.iterdir())
        identity = ["--identity", str(self.keys["recovery"][0])]
        for name, extra in {
            "identity": ["--identity", key],
            "verification identity": [*identity, "--verify-identity", key],
            "extra argument": [*identity, key],
            "output": [*identity, "--output", str(self.work / key)],
            "post-quantum key": [*identity, "--output", str(self.work / key.replace("KEY-1", "KEY-PQ-1"))],
            "help": [f"--help={key}"],
        }.items():
            with self.subTest(name):
                printed = io.StringIO()
                with redirect_stdout(printed), redirect_stderr(printed):
                    try:
                        status = reencrypt.main(valid + extra)
                    except SystemExit as stopped:
                        status = stopped.code
                self.assertNotEqual(status, 0)
                self.assertIn("error: ", printed.getvalue())
                self.assertNotIn("AGE-SECRET-KEY-", printed.getvalue())
                self.assertEqual(set(self.work.iterdir()), before)

    def test_failed_replacement_leaves_no_partial_file(self):
        self.output.mkdir()
        status, _ = self.run_command(self.recipients("new"))
        self.assertEqual(status, 1)
        self.assertEqual({path.name for path in self.work.iterdir()}, {self.snapshot.name, self.output.name})
