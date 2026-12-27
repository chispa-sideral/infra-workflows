"""Job failures cross the Sentry boundary as allowlisted data."""

from contextlib import redirect_stderr, redirect_stdout
from importlib import import_module
from io import StringIO
from itertools import product
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from sentry_sdk import Client, Transport

from infra_workflow.contracts import Rejected, Superseded
from infra_workflow.job import guarded
from infra_workflow.opentofu import process_environment


reporter = import_module("jobs.failure-diagnostics.scripts.report")


class FailureDiagnosticsTests(unittest.TestCase):
    def events(self, env):
        envelopes = []

        class RecordingTransport(Transport):
            def capture_envelope(self, envelope):
                envelopes.append(envelope)

        secret = "private-diagnostic-canary"
        with (
            patch.object(reporter, "load_sentry_dsn", return_value="https://public@example.invalid/1"),
            patch.object(
                reporter.sentry_sdk, "Client", side_effect=lambda **opts: Client(transport=RecordingTransport, **opts)
            ),
            patch.dict(os.environ, {"SENTRY_RELEASE": secret}),
            patch("socket.gethostname", return_value=secret),
        ):
            reporter.report(env | {"GITHUB_REPOSITORY": secret, "INFRA_STATE_TOKEN": secret})
        events, logs = [], []
        for envelope in envelopes:
            self.assertNotIn(secret.encode(), envelope.serialize())
            event = envelope.get_event()
            if event is not None:
                self.assertLessEqual(
                    set(event),
                    {"event_id", "timestamp", "platform", "message", "level", "environment", "tags", "fingerprint"},
                )
                events.append(event)
            for item in envelope.items:
                if item.type == "log":
                    logs.extend(json.loads(item.get_bytes())["items"])
        self.assertEqual(len(logs), len(events))
        for log, event in zip(logs, events, strict=True):
            attributes = dict(log["attributes"])
            attributes.pop("sentry.severity_number", None)
            attributes.pop("sentry.severity_text", None)
            self.assertEqual(
                {key: attribute["value"] for key, attribute in attributes.items()},
                event["tags"] | {"sentry.environment": event["environment"]},
            )
            self.assertIn(event["message"], log["body"])
            if event["tags"].get("stage") == "authorization":
                self.assertIn("Re-run all jobs", log["body"])
        return events

    def test_authorization_failure_is_reported_once(self):
        def authorize():
            raise Rejected("authorization differs from trust-gate producer")

        with TemporaryDirectory() as root:
            output = Path(root) / "step-output"
            with (
                patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
                redirect_stderr(StringIO()) as stderr,
                self.assertRaises(SystemExit) as failed,
            ):
                self.assertNotIn("GITHUB_OUTPUT", process_environment(os.environ))
                guarded(authorize, diagnostics=True)
            self.assertEqual(failed.exception.code, 1)
            self.assertIn("authorization differs from trust-gate producer", stderr.getvalue())
            self.assertEqual(output.read_text(), 'failure={"stage":"authorization"}\n')
            metadata = output.read_text().strip().removeprefix("failure=")
        events = self.events(
            {
                "INFRA_APPLY_RESULT": "failure",
                "INFRA_APPLY_FAILURE": metadata,
                "INFRA_REPORT_RESULT": "failure",
                "GITHUB_RUN_ID": "123",
                "GITHUB_RUN_ATTEMPT": "3",
            }
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(
            events[0]["tags"], {"job": "apply", "stage": "authorization", "run_id": "123", "run_attempt": "3"}
        )
        self.assertEqual(events[0]["message"], "Apply failed during run and review authorization")

    def test_only_a_moved_head_marks_the_job_superseded_and_the_job_still_fails(self):
        for error, diagnostics in product([Superseded("head moved"), Rejected("refused")], [True, False]):
            expected = 'failure={"stage":"rejected"}\n' if diagnostics else ""
            if isinstance(error, Superseded):
                expected = "superseded=true\n" + expected
            with self.subTest(error=error, diagnostics=diagnostics), TemporaryDirectory() as root:
                output = Path(root) / "step-output"
                output.touch()
                with (
                    patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
                    redirect_stderr(StringIO()) as stderr,
                    self.assertRaises(SystemExit) as failed,
                ):
                    guarded(Mock(side_effect=error), diagnostics=diagnostics)
                self.assertEqual(failed.exception.code, 1)
                self.assertIn(str(error), stderr.getvalue())
                self.assertEqual(output.read_text(), expected)

    def test_log_scrubber_drops_sdk_and_unrelated_attributes(self):
        log = {
            "body": "Apply failed",
            "attributes": {
                "job": "apply",
                "server.address": "private-runner",
                "sentry.release": "private-ref",
                "password": "private-value",
            },
        }
        self.assertEqual(reporter.scrub_log(log, {}), {"body": "Apply failed", "attributes": {"job": "apply"}})

    def test_setup_and_native_failures_keep_their_stage(self):
        for details in [
            {"stage": "setup"},
            {"stage": "artifact_download"},
            {"stage": "token_exchange", "http_status": 403, "exit_code": 1},
            {"stage": "collection_download", "http_status": 503},
            {"stage": "collection_download"},
        ]:
            with self.subTest(details=details):
                (event,) = self.events(
                    {"INFRA_PREVIEW_RESULT": "failure", "INFRA_PREVIEW_FAILURE": json.dumps(details)}
                )
                tags = {{"http_status": "http.status_code"}.get(key, key): str(value) for key, value in details.items()}
                self.assertEqual(event["tags"], {"job": "plans-preview"} | tags)
                if "http_status" in details:
                    self.assertIn(f"(HTTP {details['http_status']})", event["message"])

    def test_redacted_detail_reaches_the_message_and_bad_detail_is_dropped(self):
        detail = "Error: Failed to create key: tailscale_tailnet_key.cluster: requested tags are invalid (400)"
        for raw, expected in [(detail, detail), ("x" * 1001, None), ("two\nlines", None), ("", None)]:
            with self.subTest(raw=raw[:20]):
                (event,) = self.events(
                    {
                        "INFRA_APPLY_RESULT": "failure",
                        "INFRA_APPLY_FAILURE_DETAIL": raw,
                        "INFRA_APPLY_FAILURE": '{"stage":"provider_api","http_status":400}',
                    }
                )
                self.assertEqual(event["tags"], {"job": "apply", "stage": "provider_api", "http.status_code": "400"})
                self.assertEqual(event["message"].endswith(": " + detail), expected is not None)

    def test_missing_or_untrusted_details_fall_back_to_failed_job(self):
        for metadata in [
            "",
            '{"stage":"private-diagnostic-canary"}',
            '{"stage":"checkout","raw":"private-diagnostic-canary"}',
            '{"stage":"github_api","http_status":999}',
            '{"stage":"opentofu","exit_code":true}',
        ]:
            with self.subTest(metadata=metadata):
                (event,) = self.events(
                    {
                        "INFRA_APPLY_RESULT": "failure",
                        "INFRA_APPLY_FAILURE": metadata,
                        "GITHUB_RUN_ID": "private-diagnostic-canary",
                    }
                )
                self.assertEqual(event["tags"], {"job": "apply"})

    def test_workflow_results_fallback_and_ignored_outcomes(self):
        for key, job in [("TRUST", "trust-gate"), ("SCOPE", "scope-gate"), ("REPORT", "report")]:
            with self.subTest(job=job):
                (event,) = self.events({f"INFRA_{key}_RESULT": "failure"})
                self.assertEqual(event["tags"], {"job": job})
                self.assertTrue(event["message"].endswith("(stage unavailable)"))
        for result in ["success", "cancelled", "skipped"]:
            self.assertEqual(
                self.events({"INFRA_APPLY_RESULT": result, "INFRA_APPLY_FAILURE": '{"stage":"opentofu"}'}), []
            )

    def test_absent_sentry_is_silent_noop_and_unavailable_sender_is_best_effort(self):
        with patch.object(reporter, "load_sentry_dsn", return_value=None), redirect_stdout(StringIO()) as log:
            reporter.report({"INFRA_APPLY_RESULT": "failure"})
        self.assertEqual(log.getvalue(), "")
        for error in [Rejected("private-diagnostic-canary"), TimeoutError("private-diagnostic-canary")]:
            with patch.object(reporter, "load_sentry_dsn", side_effect=error), redirect_stdout(StringIO()) as log:
                reporter.report({"INFRA_APPLY_RESULT": "failure"})
            self.assertEqual(log.getvalue(), "::notice::Sentry failure reporting was unavailable.\n")

    def test_sentry_dsn_is_read_at_the_brokered_commit_with_the_config_identity(self):
        self.assertIsNone(reporter.load_sentry_dsn({"INFRA_STATE_TOKEN": "token"}))
        self.assertIsNone(reporter.load_sentry_dsn({"INFRA_BOOTSTRAP": "{}"}))
        with (
            TemporaryDirectory() as area,
            patch.object(reporter.runtime, "bootstrap") as bootstrap,
            patch.object(reporter, "GitState") as store,
            patch.object(reporter, "load_config") as load,
            patch.object(reporter.sops, "binary", return_value="sops"),
        ):
            boot, config = bootstrap.return_value, load.return_value
            boot.config_commit, boot.config_age_key = "c" * 40, "config-identity"
            config.files = {"sentry.sops.json": b"encrypted"}
            config.decrypt_json.return_value = {"dsn": " https://public@example.invalid/1 "}
            env = {"INFRA_BOOTSTRAP": "{}", "INFRA_STATE_TOKEN": "token", "RUNNER_TEMP": area}
            with redirect_stdout(StringIO()):
                self.assertEqual(reporter.load_sentry_dsn(env), "https://public@example.invalid/1")
            load.assert_called_once_with(store.return_value, commit="c" * 40)
            config.decrypt_json.assert_called_once_with("sentry.sops.json", "sops", "config-identity")
            # A run whose trust gate pinned another commit never reports to a later commit's destination.
            self.assertIsNone(reporter.load_sentry_dsn(env | {"INFRA_CONFIG_COMMIT": "d" * 40}))
            # The workflow passes an empty pin when the trust gate failed before pinning one.
            for pin in ("c" * 40, ""):
                with self.subTest(pin=pin), redirect_stdout(StringIO()):
                    self.assertIsNotNone(reporter.load_sentry_dsn(env | {"INFRA_CONFIG_COMMIT": pin}))
            load.assert_called_with(store.return_value, commit="c" * 40)

    def test_a_failed_bootstrap_step_is_reported_as_the_broker_bootstrap(self):
        self.assertEqual(reporter.failure_tags('{"stage":"broker_bootstrap"}'), {"stage": "broker_bootstrap"})
        self.assertEqual(reporter.failure_tags('{"stage":"github_app"}'), {})
        workflow = (Path(__file__).resolve().parents[5] / ".github/workflows/infra.yml").read_text()
        self.assertEqual(
            workflow.count("steps.github-provider.outcome == 'failure' && '{\"stage\":\"broker_bootstrap\"}'"), 2
        )
