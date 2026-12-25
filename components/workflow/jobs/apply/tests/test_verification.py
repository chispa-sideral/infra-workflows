"""Private child-process failures retain fixed, actionable receipt boundaries."""

from contextlib import redirect_stderr, redirect_stdout
from importlib import import_module
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from infra_workflow.opentofu import ToolFailure, process_environment
from infra_workflow.contracts import Rejected
from infra_workflow.job import guarded


apply = import_module("jobs.apply.scripts.apply")


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        root = Path(self.area.name)
        self.verifier = root / "reviewed.py"
        self.private = "private-output-sentinel"
        self.token = "provider-token-sentinel"
        self.executor = object.__new__(apply.Apply)
        self.executor.prepared = {"specification": {"verification": {"tool": "python", "file": "infra/verify.py"}}}
        self.executor.stacks = [{"id": "default"}]
        self.executor.scratch = root
        self.executor.identity = {"operation": "apply", "repository_id": "123"}
        self.executor.env = dict(
            os.environ,
            INFRA_STATE_TOKEN="native-state-test-capability-000000000",
            INFRA_PLAN_KEY="unselected-plan-key-sentinel",
            EXAMPLE_API_TOKEN="ambient-token",
            GH_TOKEN="unselected-token-sentinel",
            ACTIONS_ID_TOKEN_REQUEST_TOKEN="unselected-oidc-bearer",
        )
        login = {"EXAMPLE_API_TOKEN": self.token}
        self.executor.provider_credentials = {"default": login}
        self.executor.private_values = [
            {"default": {"api": {"key": "project-input-sentinel"}, "code": 7291046385}},
            login,
        ]
        self.receipt: dict[str, Any] = {
            "stacks": [{"apply": "succeeded", "readback": "succeeded", "state": {"after": "acknowledged-generation"}}],
            "verification": {"status": "not_run"},
        }

    def invoke(self):
        self.executor.prepared["sources"] = (
            {"infra/verify.py": self.verifier.read_text()} if self.verifier.is_file() else {}
        )
        self.executor.verify({"default": {"public": "output"}}, {}, self.receipt)

    def assert_failure(self, exception, category):
        original_stacks = json.dumps(self.receipt["stacks"])
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(exception):
            self.invoke()
        self.assertEqual(self.receipt["verification"], {"status": "failed", "failure": category})
        self.assertEqual(json.dumps(self.receipt["stacks"]), original_stacks)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        for secret in [self.private, self.token, "unselected-token-sentinel"]:
            self.assertNotIn(secret, json.dumps(self.receipt))

    def test_child_failure_cannot_publish_stdout_stderr_or_exception_text(self):
        self.verifier.write_text(
            "import os, sys\n"
            'print(os.environ["EXAMPLE_API_TOKEN"])\n'
            'print("private-output-sentinel", file=sys.stderr)\n'
            "sys.exit(17)\n"
        )
        self.assert_failure(ToolFailure, "process_failed")
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit):
            guarded(self.invoke)
        # The tool failure's own message is reported; the child's output never is.
        self.assertTrue(stderr.getvalue().startswith("::error::"))
        self.assertNotIn("private-output-sentinel", stderr.getvalue())
        self.assertNotIn(self.token, stderr.getvalue())

    def test_evidence_boundaries_remain_distinct_and_private(self):
        cases = [
            ('print("not-json")\n', ValueError, "invalid_json"),
            ('import sys; sys.stdout.buffer.write(b"\\xff")\n', UnicodeError, "invalid_json"),
            ('print("[]")\n', Rejected, "invalid_evidence"),
            ("print('{\"passed\": false}')\n", Rejected, "invalid_evidence"),
            ('print("x" * 65537)\n', Rejected, "evidence_too_large"),
            (
                'import json, os; print(json.dumps({"passed": True, "leak": os.environ["EXAMPLE_API_TOKEN"]}))\n',
                Rejected,
                "private_evidence_rejected",
            ),
            ('print(\'{"passed": true, "leak": "project-input-sentinel"}\')\n', Rejected, "private_evidence_rejected"),
            ('print(\'{"passed": true, "leak": 7291046385}\')\n', Rejected, "private_evidence_rejected"),
            ('print(\'{"passed": true, "leak": "code 7291046385"}\')\n', Rejected, "private_evidence_rejected"),
            # Escaped, so only the evidence as the receipt would store it shows the value.
            (
                'print(\'{"passed": true, "leak": "\\\\u0070roject-input-sentinel"}\')\n',
                Rejected,
                "private_evidence_rejected",
            ),
        ]
        for source, exception, category in cases:
            with self.subTest(category=category, source=source):
                self.verifier.write_text(source)
                self.assert_failure(exception, category)

    def test_process_start_timeout_and_unexpected_failures_do_not_serialize_diagnostics(self):
        self.verifier.write_text("print('{\"passed\": true}')\n")
        timeout = subprocess.TimeoutExpired(
            [self.token], 1200, output=self.token.encode(), stderr=self.private.encode()
        )
        for error, category in [
            (OSError(self.token), "process_start_failed"),
            (timeout, "process_timeout"),
            (RuntimeError(self.private), "verification_failed"),
        ]:
            with self.subTest(category=category), patch.object(apply, "command", side_effect=error):
                self.assert_failure(type(error), category)

    def test_preparation_failures_are_failed_not_unknown_and_do_not_start_child(self):
        with patch.object(apply, "command") as command:
            self.assert_failure(Rejected, "preparation_failed")
            with patch.object(apply, "execution_copy", side_effect=OSError):
                self.assert_failure(OSError, "preparation_failed")
        command.assert_not_called()

    def test_success_uses_private_input_and_only_selected_capabilities(self):
        self.verifier.write_text(
            "import json, os, pathlib, stat, sys\n"
            'assert pathlib.Path("infra/verify.py").resolve() == pathlib.Path(__file__).resolve()\n'
            'assert not pathlib.Path("infra/terraform.tfstate").exists()\n'
            "path = pathlib.Path(sys.argv[1])\n"
            "assert stat.S_IMODE(path.stat().st_mode) == 0o600\n"
            "value = json.loads(path.read_text())\n"
            'assert "private_outputs" not in value\n'
            'assert value["outputs"]["default"]["public"] == "output"\n'
            'assert value["operation"] == "apply"\n'
            'assert os.environ["EXAMPLE_API_TOKEN"] == "provider-token-sentinel"\n'
            'assert "ACTIONS_ID_TOKEN_REQUEST_TOKEN" not in os.environ\n'
            'assert "INFRA_STATE_TOKEN" not in os.environ\n'
            'assert "INFRA_PLAN_KEY" not in os.environ and "TF_ENCRYPTION" not in os.environ\n'
            'assert "GH_TOKEN" not in os.environ\n'
            'print(json.dumps({"passed": True, "readback": "confirmed"}))\n'
        )
        with patch.object(apply, "command", wraps=apply.command) as command:
            self.invoke()
        _, cwd, environment = command.call_args.args
        self.assertTrue(cwd.is_relative_to(self.executor.scratch))
        self.assertEqual(
            environment, process_environment(self.executor.env) | self.executor.provider_credentials["default"]
        )
        self.assertEqual(
            self.receipt["verification"], {"status": "succeeded", "evidence": {"passed": True, "readback": "confirmed"}}
        )

    def test_with_several_stacks_the_verifier_gets_no_login_and_may_disclose_none(self):
        self.executor.stacks = [{"id": "one"}, {"id": "two"}]
        logins = [{"EXAMPLE_API_TOKEN": "first-token-sentinel"}, {"EXAMPLE_API_TOKEN": "second-token-sentinel"}]
        self.executor.provider_credentials = dict(zip(["one", "two"], logins, strict=True))
        self.executor.private_values = [{}, *logins]
        self.verifier.write_text(
            'import json, os\nprint(json.dumps({"passed": "EXAMPLE_API_TOKEN" not in os.environ}))\n'
        )
        self.invoke()
        self.assertEqual(self.receipt["verification"]["status"], "succeeded")
        for login in logins:
            self.verifier.write_text(f'print(\'{{"passed": true, "leak": "{login["EXAMPLE_API_TOKEN"]}"}}\')\n')
            self.assert_failure(Rejected, "private_evidence_rejected")
