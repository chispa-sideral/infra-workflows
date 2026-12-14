"""Exercise selective SOPS state and reconstruction of the native values."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from shared import sops, state_codec as codec
from shared.contracts import Rejected


@unittest.skipUnless(shutil.which("age-keygen"), "age required")
class StateCodecTests(unittest.TestCase):
    def test_dynamic_values_outputs_and_readable_values_round_trip(self):
        with tempfile.TemporaryDirectory() as area:
            executable = shutil.which("sops") or sops.binary(Path(area))
            keys = [subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL) for _ in range(3)]
            recipients = [subprocess.check_output(["age-keygen", "-y"], input=key).strip().decode() for key in keys]
            resource = {"mode": "managed", "type": "terraform_data", "name": "x"}
            fields = {"label": "public-label", "values": ["private-value", 123456789012345678901234567890]}
            instance = {
                "attributes": {"input": {"type": ["object", {}], "value": fields}},
                "deposed": "deadbeef",
                "private": "opaque-private",
            }
            state = {
                "version": 4,
                "lineage": "lineage",
                "serial": 9,
                "outputs": {"key": {"sensitive": True, "value": "private-output"}},
                "resources": [resource | {"instances": [instance]}],
            }
            viewed = resource | {
                "deposed_key": "deadbeef",
                "values": {"input": fields},
                "sensitive_values": {"input": {"values": [True, False]}},
            }
            view = {"values": {"root_module": {"resources": [viewed]}}}

            for count in (1, 2, 3):
                with self.subTest(recipients=count):
                    encrypted = codec.encrypt_state(executable, codec.encode(state), view, recipients[:count])
                    for private in (b"private-value", b"opaque-private", b"private-output"):
                        self.assertNotIn(private, encrypted)
                    self.assertIn(b"123456789012345678901234567890", encrypted)
                    self.assertIn(b"public-label", encrypted)
                    for key in keys[:count]:
                        self.assertEqual(codec.load(codec.decrypt_state(executable, encrypted, key.decode())), state)
                    with self.assertRaisesRegex(Rejected, "readable state data differs"):
                        codec.decrypt_state(
                            executable, encrypted.replace(b"public-label", b"changed"), keys[0].decode()
                        )

    def test_recipient_contract(self):
        keys = ["age1" + char * 58 for char in "qpzr"]
        for count in (1, 2, 3):
            self.assertEqual(codec.recipients(keys[:count]), keys[:count])
        for bad in ([], keys, [keys[0], keys[0]], ["invalid"]):
            with self.subTest(bad=bad), self.assertRaises(Rejected):
                codec.recipients(bad)
