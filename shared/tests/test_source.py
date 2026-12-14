"""Tool selection discovers native files without a consumer approval/config API."""

from pathlib import Path
import tempfile
import unittest

from shared.contracts import Rejected
from shared.source import discover


class SpecificationTests(unittest.TestCase):
    def test_one_root_holds_every_environment_as_modules(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            (root / "infra/env").mkdir(parents=True)
            (root / "infra/main.tf").write_text('module "test" { source = "./env" }\n'
                                                'module "production" { source = "./env" }\n')
            (root / "infra/env/main.tf").write_text('resource "terraform_data" "site" {}')
            (root / "infra/test").mkdir()
            (root / "infra/test/main.tf").write_text("terraform {}")
            spec = discover(root)
            # Subdirectories are modules of the one root, never separate roots or stacks.
            self.assertEqual(spec, {"stacks": [{"id": "default", "tool": "opentofu", "directory": "infra"}]})
            self.assertNotIn("environment", spec)

    def test_native_root_is_single_stack_and_native_modules_are_not_extra_stacks(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            (root / "infra/modules/example").mkdir(parents=True)
            (root / "infra/main.tf").write_text('module "example" { source = "./modules/example" }')
            (root / "infra/modules/example/main.tf").write_text('resource "terraform_data" "example" {}')
            (root / "infra/verify.py").write_text("print('readback')")
            spec = discover(root)
            self.assertEqual(spec["stacks"], [{"id": "default", "tool": "opentofu", "directory": "infra"}])
            self.assertEqual(spec["verification"]["file"], "infra/verify.py")
            self.assertNotIn("acceptance", spec)
            self.assertNotIn("inputs", spec["stacks"][0])

    def test_empty_or_missing_native_root_fails_closed(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            with self.assertRaises(Rejected):
                discover(root)
            (root / "infra").mkdir()
            with self.assertRaises(Rejected):
                discover(root)
            # Keep the root for a native plan which destroys removed resources.
            (root / "infra/main.tf").write_text('terraform { required_version = "= 1.12.3" }')
            self.assertEqual(len(discover(root)["stacks"]), 1)

    def test_locked_provider_addresses_are_normalized_and_symlinked_inputs_are_refused(self):
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            (root / "infra").mkdir()
            (root / "infra/main.tf.json").write_text("{}")
            lock = root / "infra/.terraform.lock.hcl"
            lock.write_text('provider "registry.terraform.io/example/DNS" {}\n'
                            'provider "registry.opentofu.org/example/dns" {}\n'
                            'provider "registry.opentofu.org/other/dns" {}\n'
                            'provider "registry.example.org/example/service" {}')
            self.assertEqual(discover(root)["providers"], ["example/dns", "other/dns"])
            lock.write_text('provider "registry.example.org/example/dns" {}')
            self.assertNotIn("providers", discover(root))
            lock.unlink()
            (root / "elsewhere").write_text("private")
            lock.symlink_to(root / "elsewhere")
            with self.assertRaises(Rejected):
                discover(root)
