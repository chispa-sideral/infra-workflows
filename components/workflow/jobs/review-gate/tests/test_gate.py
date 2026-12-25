"""Review the exact local source closure."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow.source import closure as select, git as source_git
from infra_workflow.contracts import Rejected

ROOTS = [{"id": "default", "adapter": "opentofu", "path": "infra"}]


def closure(root, revision, extra="", stacks=ROOTS):
    return select(root, revision, stacks, extra)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.root = Path(self.area.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.test")
        self.write("infra/main.tf", "terraform {}\n")
        self.base = self.commit()
        self.event = self.root / ".git/event.json"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.DEVNULL).decode().strip()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "Fixture")
        return self.git("rev-parse", "HEAD")

    def test_root_recurses_shared_local_modules_before_credentials(self):
        self.write(
            "infra/main.tf",
            'module "test" { source = "../modules/shared" }\nmodule "production" { source = "../modules/shared" }',
        )
        self.write("modules/shared/main.tf", 'module "nested" { source = "../nested" }')
        self.write("modules/nested/main.tf", 'resource "terraform_data" "proof" {}')
        revision = self.commit()
        selected = closure(self.root, revision)
        self.assertIn("modules/shared/main.tf", selected)
        self.assertIn("modules/nested/main.tf", selected)
        self.assertNotIn("README.md", selected)
        self.base = revision
        self.write("modules/nested/main.tf", 'resource "terraform_data" "proof" { input = "changed" }')
        self.commit()
        self.assertIn("modules/nested/main.tf", closure(self.root, self.git("rev-parse", "HEAD")))
        self.write("infra/main.tf", 'module "remote" { source = "unreviewed/remote/module" }')
        with self.assertRaisesRegex(Rejected, "remote module"):
            closure(self.root, self.commit())

    def test_modules_of_every_opentofu_stack_and_of_no_other_stack_are_followed(self):
        self.write("infra/app/main.tf", 'module "shared" { source = "../../modules/app" }')
        self.write("modules/app/main.tf", "terraform {}")
        self.write("infra/other/main.tf", 'module "x" { source = "unreviewed/remote/module" }')
        revision = self.commit()
        app = {"id": "app", "adapter": "opentofu", "path": "infra/app"}
        other = {"id": "other", "adapter": "stub", "path": "infra/other"}
        self.assertNotIn("modules/app/main.tf", closure(self.root, revision))
        selected = closure(self.root, revision, stacks=[*ROOTS, app, other])
        self.assertLessEqual({"modules/app/main.tf", "infra/other/main.tf"}, selected)

    def test_dependencies_are_exact_and_unrelated_binary_is_excluded(self):
        self.write("modules/m/main.tf", "terraform {}")
        self.write("infra/main.tf", 'module "m" { source = "../modules/m" }')
        (self.root / "photo.bin").write_bytes(b"\xff")
        revision = self.commit()
        selected = closure(self.root, revision)
        self.assertIn("modules/m/main.tf", selected)
        self.assertNotIn("photo.bin", selected)
        from infra_workflow.github import snapshot

        self.assertNotIn("photo.bin", snapshot(self.root, revision, selected))
        self.write("infra/main.tf", 'module "m" { source = "git::https://example.test/mod.git?ref=main" }')
        with self.assertRaises(Rejected):
            closure(self.root, self.commit())

    def test_remote_modules_fail_before_any_credential_or_model_access(self):
        for source in [
            'source = "git::https://example.test/mod.git?ref=' + "a" * 40 + '"',
            'source = "owner/module/provider"\n version = "1.2.3"',
        ]:
            self.write("infra/main.tf", 'module "m" {\n' + source + "\n}")
            with self.subTest(source=source), self.assertRaisesRegex(Rejected, "remote module bodies"):
                closure(self.root, self.commit())

    def test_commented_hcl_and_json_discover_the_same_recursive_local_modules(self):
        self.write("modules/outer/main.tf", 'module "inner" { source = "../inner" }')
        self.write("modules/inner/main.tf", "terraform {}")
        for name, body in [
            (
                "infra/main.tf",
                '# module comment\nmodule "outer" {\n  # source comment\n  source = "../modules/outer" # inline\n}\n',
            ),
            ("infra/main.tf.json", json.dumps({"module": {"outer": {"source": "../modules/outer"}}})),
        ]:
            with self.subTest(name=name):
                (self.root / "infra/main.tf").unlink(missing_ok=True)
                (self.root / "infra/main.tf.json").unlink(missing_ok=True)
                self.write(name, body)
                selected = closure(self.root, self.commit())
                self.assertIn("modules/outer/main.tf", selected)
                self.assertIn("modules/inner/main.tf", selected)

    def test_shared_module_is_read_once_and_only_native_files_are_parsed(self):
        self.write(
            "infra/main.tf",
            'module "a" { source = "../modules/shared" }\nmodule "b" { source = "./../modules/shared" }',
        )
        self.write("modules/shared/main.tf", "terraform {}")
        self.write("modules/shared/README.md", 'module "x" { source = "unreviewed/remote/module" }')
        self.write("modules/shared/nested/main.tf", 'module "x" { source = "unreviewed/remote/module" }')
        self.write("docs/notes.md", "unrelated")
        revision = self.commit()
        with patch("infra_workflow.source.git", wraps=source_git) as git:
            selected = closure(self.root, revision, "docs/**")
        shows = [call.args[2] for call in git.call_args_list if call.args[1] == "show"]
        self.assertEqual(shows, [revision + ":infra/main.tf", revision + ":modules/shared/main.tf"])
        self.assertEqual(
            selected,
            {
                "infra/main.tf",
                "modules/shared/main.tf",
                "modules/shared/README.md",
                "modules/shared/nested/main.tf",
                "docs/notes.md",
            },
        )

    def test_module_sources_reject_dynamic_and_escaping_paths(self):
        for source, message in [
            ('"${var.module_source}"', "module source must be literal"),
            ('"../../outside"', "local module escapes repository"),
        ]:
            with self.subTest(source=source):
                self.write("infra/main.tf", 'module "m" { source = ' + source + " }")
                with self.assertRaisesRegex(Rejected, message):
                    closure(self.root, self.commit())
