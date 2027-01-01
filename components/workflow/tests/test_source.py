"""Each declared stack is validated by its adapter before anything is reviewed or run."""

from pathlib import Path
import tempfile
import unittest

from infra_workflow.contracts import Rejected
from infra_workflow.source import discover


def stack(stack_id="default", path="infra", **extra):
    return {"id": stack_id, "adapter": "opentofu", "path": path} | extra


class SpecificationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.write("infra/main.tf", 'module "example" { source = "./modules/example" }')

    def write(self, name, body=""):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path

    def test_only_declared_stacks_run_in_their_declared_order(self):
        self.write("infra/modules/example/main.tf", 'resource "terraform_data" "example" {}')
        self.write("infra/app/main.tf.json", "{}")
        self.write("infra/verify.py", "print('readback')")
        found = [stack(providers=[]), stack("app", "infra/app", providers=[])]
        # Subdirectories are modules, never stacks of their own, until the scope declares them.
        self.assertEqual(discover(self.root, [stack()])["stacks"], found[:1])
        spec = discover(self.root, [stack("app", "infra/app"), stack()])
        self.assertEqual(spec["stacks"], found[::-1])
        self.assertEqual(spec["verification"], {"tool": "python", "file": "infra/verify.py"})

    def test_a_missing_empty_or_symlinked_stack_directory_fails_closed(self):
        self.write("infra/empty/notes.md")
        (self.root / "infra/linked").symlink_to(self.root / "infra/modules")
        self.write("infra/modules/main.tf")
        for path in ["infra/absent", "infra/empty", "infra/linked"]:
            with self.subTest(path=path), self.assertRaises(Rejected):
                discover(self.root, [stack(path=path)])
        # Keep the root for a native plan which destroys removed resources.
        self.write("infra/main.tf", 'terraform { required_version = "= 1.12.5" }')
        self.assertEqual(len(discover(self.root, [stack()])["stacks"]), 1)

    def test_committed_opentofu_working_files_are_refused(self):
        for name in ["terraform.tfstate", "terraform.tfstate.backup", ".terraform/modules.json", "saved.tfplan"]:
            path = self.write("infra/" + name)
            with self.subTest(name=name), self.assertRaisesRegex(Rejected, "must not commit"):
                discover(self.root, [stack()])
            path.unlink()
            if path.parent.name == ".terraform":
                path.parent.rmdir()
        discover(self.root, [stack()])

    def test_an_adapter_this_release_does_not_have_is_refused(self):
        with self.assertRaisesRegex(Rejected, "adapter is not supported"):
            discover(self.root, [stack(), stack("other", "infra/modules") | {"adapter": "other"}])

    def test_locked_provider_addresses_are_normalized_and_symlinked_inputs_are_refused(self):
        lock = self.write(
            "infra/.terraform.lock.hcl",
            'provider "registry.terraform.io/example/DNS" {}\n'
            'provider "registry.opentofu.org/example/dns" {}\n'
            'provider "registry.opentofu.org/other/dns" {}\n'
            'provider "registry.example.org/example/service" {}',
        )
        self.assertEqual(discover(self.root, [stack()])["stacks"][0]["providers"], ["example/dns", "other/dns"])
        lock.write_text('provider "registry.example.org/example/dns" {}')
        self.assertEqual(discover(self.root, [stack()])["stacks"][0]["providers"], [])
        lock.unlink()
        self.write("elsewhere", "private")
        lock.symlink_to(self.root / "elsewhere")
        with self.assertRaises(Rejected):
            discover(self.root, [stack()])

    def test_each_stack_has_its_own_providers_and_the_scope_can_only_narrow_them(self):
        self.write(
            "infra/.terraform.lock.hcl",
            'provider "registry.opentofu.org/example/dns" {}\n'
            'provider "registry.opentofu.org/integrations/github" {}\n',
        )
        self.write("infra/app/main.tf")
        self.write("infra/app/.terraform.lock.hcl", 'provider "registry.opentofu.org/example/app" {}')
        spec = discover(self.root, [stack(providers=["example/dns"]), stack("app", "infra/app")])
        self.assertEqual([entry["providers"] for entry in spec["stacks"]], [["example/dns"], ["example/app"]])
        with self.assertRaisesRegex(Rejected, "stack app declares providers its source does not use"):
            discover(self.root, [stack("app", "infra/app", providers=["example/dns"])])

    def test_a_stack_with_cloudflare_permissions_must_use_that_provider(self):
        locked = self.write("infra/.terraform.lock.hcl", 'provider "registry.opentofu.org/cloudflare/cloudflare" {}\n')
        declared = stack(cloudflare={})
        self.assertEqual(
            discover(self.root, [declared])["stacks"], [declared | {"providers": ["cloudflare/cloudflare"]}]
        )
        locked.write_text(locked.read_text() + 'provider "registry.opentofu.org/example/dns" {}\n')
        for providers in (["example/dns"], None):
            if providers is None:
                locked.unlink()
            with self.subTest(providers=providers), self.assertRaisesRegex(Rejected, "not among its providers"):
                discover(self.root, [declared | ({"providers": providers} if providers else {})])

    def test_a_stack_of_another_tenant_cannot_use_the_callers_github_login(self):
        self.write(
            "infra/.terraform.lock.hcl",
            'provider "registry.opentofu.org/cloudflare/cloudflare" {}\n'
            'provider "registry.opentofu.org/integrations/github" {}\n',
        )
        foreign = stack(cloudflare={}, tenant="777")
        with self.assertRaisesRegex(Rejected, "cannot use integrations/github"):
            discover(self.root, [foreign])
        discover(self.root, [foreign | {"providers": ["cloudflare/cloudflare"]}])
