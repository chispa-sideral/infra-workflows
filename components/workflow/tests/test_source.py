"""Each declared stack is validated by its adapter before anything is reviewed or run."""

import json
from pathlib import Path
import tempfile
import unittest

from infra_workflow.contracts import Rejected
from infra_workflow.source import discover


def stack(stack_id="default", path="infra", **extra):
    return {"id": stack_id, "adapter": "opentofu", "path": path} | extra


DECLARED = {"type": "string", "ephemeral": True, "sensitive": True}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.write("infra/main.tf", 'module "example" { source = "./modules/example" }')

    def write(self, name, body=""):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path


class SpecificationTests(Fixture):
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


VARIABLE = 'variable "cloudflare_api_token_777" {\n  type      = string\n  ephemeral = true\n  sensitive = true\n}\n'


class TenantLoginTests(Fixture):
    """A root asks for another tenant's login with a variable that OpenTofu keeps out of plans and state."""

    def setUp(self):
        super().setUp()
        self.write("infra/.terraform.lock.hcl", 'provider "registry.opentofu.org/cloudflare/cloudflare" {}\n')
        self.write("infra/tenants.tf", VARIABLE)

    def logins(self, **changes):
        (found,) = discover(self.root, [stack(**changes)], "456")["stacks"]
        return found.get("tenant_logins")

    def test_each_variable_asks_for_the_login_of_the_tenant_it_names(self):
        self.write("infra/more.tf.json", json.dumps({"variable": {"cloudflare_api_token_1000": DECLARED}}))
        # Anything else with a similar name is the project's own, and so is a module's variable.
        self.write("infra/own.tf", 'variable "cloudflare_api_token_main" {}\nvariable "cloudflare_api_token_0777" {}\n')
        self.write("infra/modules/example/main.tf", VARIABLE.replace("777", "778"))
        self.assertEqual(self.logins(), ["777/cloudflare/cloudflare", "1000/cloudflare/cloudflare"])
        (self.root / "infra/tenants.tf").unlink()
        (self.root / "infra/more.tf.json").unlink()
        self.assertIsNone(self.logins())

    def test_the_variable_needs_the_provider_and_another_tenant(self):
        with self.assertRaisesRegex(Rejected, "needs cloudflare/cloudflare among the stack's providers"):
            self.write("infra/.terraform.lock.hcl", 'provider "registry.opentofu.org/example/dns" {}\n')
            self.logins()
        self.setUp()
        self.write("infra/tenants.tf", VARIABLE.replace("777", "456"))
        with self.assertRaisesRegex(Rejected, "names this repository's own tenant"):
            self.logins()

    def test_a_variable_that_could_reach_a_plan_or_state_is_refused_however_it_is_written(self):
        loose = VARIABLE.replace("  ephemeral = true\n", "")
        merged = 'variable "cloudflare_api_token_777" {\n  ephemeral = false\n}\n'
        escaped = '{"variable": {"\\u0063loudflare_api_token_777": %s}}'
        property_twice = '{"type": "string", "sensitive": true, "ephemeral": false, "ephemeral": true}'
        twice = '{"variable": {"cloudflare_api_token_777": {"ephemeral": false}, "cloudflare_api_token_777": %s}}'
        for name, files in {
            "no ephemeral": {"tenants.tf": loose},
            "no sensitive": {"tenants.tf": VARIABLE.replace("  sensitive = true\n", "")},
            "no type": {"tenants.tf": VARIABLE.replace("  type      = string\n", "")},
            "another type": {"tenants.tf": VARIABLE.replace("= string", "= any")},
            "an expression": {"tenants.tf": VARIABLE.replace("ephemeral = true", "ephemeral = !false")},
            "an override file": {"x_override.tf": merged},
            "a JSON override file": {"override.tf.json": json.dumps({"variable": {"cloudflare_api_token_777": {}}})},
            "a JSON list": {"x.tf.json": json.dumps([{"variable": [{"cloudflare_api_token_777": [{}]}]}])},
            "a repeated JSON name": {"tenants.tf": "", "x.tf.json": twice % json.dumps(DECLARED)},
            "an escaped name": {"x_override.tf": merged.replace('"c', '"\\u0063')},
            "only an escaped name": {"tenants.tf": loose.replace('"c', '"\\U00000063')},
            "only an escaped JSON name": {
                "tenants.tf": "",
                "x.tf.json": escaped % json.dumps(DECLARED | {"type": "any"}),
            },
            "a repeated JSON property": {"tenants.tf": "", "x.tf.json": escaped % property_twice},
            "a file that takes its place": {"tenants.tofu": loose},
            "an OpenTofu override file": {"override.tofu": merged},
            "a repeated block": {"tenants.tf": VARIABLE * 2},
        }.items():
            with self.subTest(name):
                written = [self.write("infra/" + file, body) for file, body in files.items()]
                with self.assertRaisesRegex(Rejected, "needs one declaration"):
                    self.logins()
                for path in written:
                    path.unlink()
                self.write("infra/tenants.tf", VARIABLE)

    def test_an_escaped_declaration_is_found_and_held_to_the_same_rules(self):
        (self.root / "infra/tenants.tf").unlink()
        name = "\\u0063loudflare_api_token_777"
        for file, body in {
            "x.tf.json": '{"variable": {"%s": %s}}' % (name, json.dumps(DECLARED)),
            "x.tf": VARIABLE.replace("cloudflare_api_token_777", name),
        }.items():
            path = self.write("infra/" + file, body)
            values = self.write("infra/terraform.tfvars", 'cloudflare_api_token_777 = "x"\n')
            with self.subTest(file):
                with self.assertRaisesRegex(Rejected, "must not mention"):
                    self.logins()
                values.unlink()
                self.assertEqual(self.logins(), ["777/cloudflare/cloudflare"])
            path.unlink()

    def test_a_root_without_such_a_variable_may_repeat_or_escape_what_it_likes(self):
        self.write("infra/tenants.tf", "# no cloudflare_api_token_ here\n")
        self.write("infra/x.tf.json", '{"//": 1, "//": 2, "locals": {"a": 1, "a": "\\u0063"}}')
        self.assertIsNone(self.logins())
        # This parser reads no such identifier, and such a file was never parsed here.
        self.write("infra/tenants.tf", "")
        self.write("infra/x.tofu", '# \\UFFFFFFFF \\uD800\nlocals {\n  caf\u00e9 = "\\u00e9"\n}\n')
        self.assertIsNone(self.logins())

    def test_files_opentofu_does_not_load_change_nothing(self):
        for name in ("tenants.tf", ".hidden.tf", "notes.txt", "old.tf.bak"):
            self.write("infra/" + name, 'variable "cloudflare_api_token_778" {}\n')
        self.write("infra/tenants.tofu", VARIABLE)
        self.assertEqual(self.logins(), ["777/cloudflare/cloudflare"])

    def test_no_variable_file_may_set_it(self):
        # OpenTofu prefers these to the environment: the alias would act on an account nobody reviewed.
        for name in ("terraform.tfvars", "x.auto.tfvars", "terraform.tfvars.json", "x.auto.tfvars.json"):
            own, other = 'cloudflare_api_token_777 = "x"\n', 'region = "x"\n'
            if name.endswith(".json"):
                own, other = '{"cloudflare_api_token_\\u0037\\u0037\\u0037": "x"}', '{"region": "x"}'
            path = self.write("infra/" + name, own)
            with self.subTest(name=name), self.assertRaisesRegex(Rejected, name + " must not mention"):
                self.logins()
            path.write_text(other)
            self.assertEqual(self.logins(), ["777/cloudflare/cloudflare"])
