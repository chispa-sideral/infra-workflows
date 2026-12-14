from importlib import import_module
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

prepare = import_module("jobs.github-provider.scripts.prepare")


class PrepareTests(unittest.TestCase):
    def test_only_ordinary_consumers_request_the_github_provider_app(self):
        with tempfile.TemporaryDirectory() as area:
            lock = Path(area) / "infra/.terraform.lock.hcl"
            lock.parent.mkdir()
            lock.write_text('provider "registry.opentofu.org/integrations/github" {}')
            for repo, needed in [("Owner/State", "false"), ("owner/project", "true")]:
                with (
                    self.subTest(repo=repo),
                    patch.dict(os.environ, INFRA_CONSUMER=area, GITHUB_REPOSITORY=repo),
                    patch.object(prepare.runtime, "bootstrap") as bootstrap,
                    patch.object(prepare, "_multiline_output"),
                    patch.object(prepare, "output") as output,
                ):
                    bootstrap.return_value.state_repository = "owner/state"
                    prepare.prepare_state()
                    output.assert_any_call("needs-provider", needed)
