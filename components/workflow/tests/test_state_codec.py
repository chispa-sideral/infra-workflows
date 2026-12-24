"""Exercise selective SOPS state and reconstruction of the native values."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from infra_workflow import sops, state_codec as codec
from infra_workflow.contracts import Rejected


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

    def test_export_recipients_and_binary_output_encryption(self):
        alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        many = [f"age1{'q' * 56}{alphabet[i // 32]}{alphabet[i % 32]}" for i in range(66)]
        self.assertEqual(codec.export_recipients(many[:65]), many[:65])
        for bad in ([], many, [many[0], many[0]], ["invalid"]):
            with self.subTest(bad=bad), self.assertRaises(Rejected):
                codec.export_recipients(bad)

        with tempfile.TemporaryDirectory() as area:
            executable = shutil.which("sops") or sops.binary(Path(area))
            keys = [subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL) for _ in range(3)]
            recipients = [subprocess.check_output(["age-keygen", "-y"], input=key).strip().decode() for key in keys]
            payloads = [
                {
                    "SECRET_KEY": "super-secret-value",
                    "empty_str": "",
                    "null_val": None,
                    "empty_list": [],
                    "big_int": 123456789012345678901234567890,
                    "sops": "literal-sops-key",
                },
                "plain-token-value",
                ["a", "b"],
                None,
            ]
            for payload in payloads:
                with self.subTest(payload=type(payload).__name__):
                    ciphertext = codec.encrypt_output(executable, payload, recipients[:2])
                    for needle in (b"SECRET_KEY", b"super-secret-value", b"literal-sops-key", b"plain-token-value"):
                        self.assertNotIn(needle, ciphertext)
                    self.assertEqual(codec.sops_recipients(ciphertext), set(recipients[:2]))
                    for key in keys[:2]:
                        decrypted = subprocess.check_output(
                            [
                                str(executable),
                                "--config",
                                "/dev/null",
                                "decrypt",
                                "--input-type",
                                "json",
                                "--output-type",
                                "binary",
                                "/dev/stdin",
                            ],
                            input=ciphertext,
                            env={"SOPS_AGE_KEY": key.decode()},
                        )
                        self.assertEqual(codec.load(decrypted), payload)
                    denied = subprocess.run(
                        [
                            str(executable),
                            "--config",
                            "/dev/null",
                            "decrypt",
                            "--input-type",
                            "json",
                            "--output-type",
                            "binary",
                            "/dev/stdin",
                        ],
                        input=ciphertext,
                        capture_output=True,
                        env={"SOPS_AGE_KEY": keys[2].decode()},
                    )
                    self.assertNotEqual(denied.returncode, 0)

        for malformed in (b"not-json", b"[]", b"{}", b'{"sops": {}}', b'{"sops": {"age": []}}'):
            self.assertIsNone(codec.sops_recipients(malformed))
