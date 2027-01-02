"""The Odoo issuer: its settings, whose key a stack gets, what it sends to Odoo and what it accepts back."""

import json
import unittest
from unittest.mock import patch

from infra_broker.issuers import odoo
from infra_broker.transport import Denied

SETTINGS: dict = {
    "url": "https://odoo.example.invalid",
    "database": "example",
    "login": "broker@example.invalid",
    "action_id": 89,
}
PASSWORD, KEY = "service-password", "0123456789abcdef" * 2
SECRET = {"url": SETTINGS["url"], "password": PASSWORD}


class OdooIssuerTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.answers: dict = {
            "authenticate": 6,
            "mint": {"keys": [{"login": "erp", "api_key": KEY}, {"login": "crm", "api_key": KEY[::-1]}]},
            "revoke": {"revoked": 2},
        }
        self.enterContext(patch.object(odoo, "fetch", side_effect=self.fetch))

    def fetch(self, method, url, headers, body):
        self.requests.append((method, url, headers, body["params"]))
        call = body["params"]
        name = call["method"]
        if name == "execute_kw":
            name = call["args"][-1]["context"]["infra_workflows"]["operation"]
        answer = self.answers[name]
        if isinstance(answer, tuple):
            return answer
        return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": answer}).encode()

    def issue(self, secret=None):
        return odoo.issue(SETTINGS, SECRET if secret is None else secret, "9001", [{"odoo_user": 34}, {"odoo_user": 7}])

    def refused(self, status, category, call):
        with self.assertRaises(Denied) as denied:
            call()
        self.assertEqual((denied.exception.status, denied.exception.category), (status, category))

    def test_every_stack_gets_its_own_key_from_one_login_and_one_call_of_the_action(self):
        target = {"url": SETTINGS["url"], "database": "example"}
        self.assertEqual(
            self.issue(), [target | {"login": "erp", "api_key": KEY}, target | {"login": "crm", "api_key": KEY[::-1]}]
        )
        self.assertEqual([request[:2] for request in self.requests], [("POST", SETTINGS["url"] + "/jsonrpc")] * 2)
        login, action = [request[3] for request in self.requests]
        self.assertEqual(
            login,
            {"service": "common", "method": "authenticate", "args": ("example", SETTINGS["login"], PASSWORD, {})},
        )
        self.assertEqual(action["service"], "object")
        self.assertEqual(action["args"][:6], ("example", 6, PASSWORD, "ir.actions.server", "run", [[89]]))
        self.assertEqual(
            action["args"][6],
            {"context": {"infra_workflows": {"operation": "mint", "check_run_id": "9001", "user_ids": [34, 7]}}},
        )

    def test_the_tenants_user_runs_every_stack_and_a_stacks_own_only_where_the_tenant_sets_none(self):
        for settings, stacks, users in [
            (SETTINGS | {"job_user": 40}, [{"id": "erp"}, {"id": "crm"}], [40, 40]),
            (SETTINGS | {"job_user": 40}, [{"id": "erp", "odoo_user": 34}, {"id": "crm"}], [40, 40]),
            (SETTINGS, [{"id": "erp", "odoo_user": 34}, {"id": "crm", "odoo_user": 7}], [34, 7]),
        ]:
            with self.subTest(settings=settings, stacks=stacks):
                odoo.issue(settings, SECRET, "9001", stacks)
                self.assertEqual(self.requests[-1][3]["args"][6]["context"]["infra_workflows"]["user_ids"], users)
        self.requests.clear()
        stacks = [{"id": "erp", "odoo_user": 34}, {"id": "crm"}]
        self.refused(403, "issuer_settings", lambda: odoo.issue(SETTINGS, SECRET, "9001", stacks))
        self.assertEqual(self.requests, [])

    def test_a_runtime_key_is_asked_for_apart_from_the_jobs_own_and_only_the_key_is_returned(self):
        self.answers["mint_runtime"] = self.answers["mint"]
        self.assertEqual(odoo.issue_runtime(SETTINGS, SECRET, "9001", [57, 58]), [KEY, KEY[::-1]])
        self.assertEqual(
            self.requests[-1][3]["args"][6]["context"]["infra_workflows"],
            {"operation": "mint_runtime", "check_run_id": "9001", "user_ids": [57, 58]},
        )
        self.refused(502, "odoo", lambda: odoo.issue_runtime(SETTINGS, SECRET, "9001", [57]))

    def test_revocation_names_the_job_alone(self):
        odoo.revoke(SETTINGS, SECRET, "9001")
        self.assertEqual(
            self.requests[-1][3]["args"][6],
            {"context": {"infra_workflows": {"operation": "revoke", "check_run_id": "9001"}}},
        )

    def test_the_password_is_sent_only_to_the_host_it_was_wrapped_for(self):
        for secret in (
            SECRET | {"url": "https://other.example.invalid"},
            {"url": SETTINGS["url"]},
            SECRET | {"password": ""},
            SECRET | {"extra": "x"},
            {},
        ):
            with self.subTest(secret=secret):
                self.refused(403, "key", lambda: self.issue(secret))
                self.refused(403, "key", lambda: odoo.revoke(SETTINGS, secret, "9001"))
        self.assertEqual(self.requests, [])

    def test_failures_become_fixed_categories(self):
        error = (200, json.dumps({"error": {"data": {"debug": PASSWORD + KEY}}}).encode())
        key = {"login": "erp", "api_key": KEY}
        for step, answer, category in [
            ("authenticate", False, "odoo_login"),
            ("authenticate", error, "odoo"),
            ("mint", error, "odoo"),
            ("mint", (500, b""), "odoo"),
            ("mint", (200, b"<html>"), "odoo"),
            ("mint", False, "odoo"),
            ("mint", {"keys": [key]}, "odoo"),
            ("mint", {"keys": [key, KEY]}, "odoo"),
            ("mint", {"keys": [key, key | {"api_key": "short"}]}, "odoo"),
            ("mint", {"keys": [key, key | {"login": "a\nb"}]}, "odoo"),
        ]:
            with self.subTest(step=step, answer=answer), patch.dict(self.answers, {step: answer}):
                self.refused(502, category, self.issue)
        with patch.dict(self.answers, {"revoke": {"revoked": KEY}}):
            self.refused(502, "odoo", lambda: odoo.revoke(SETTINGS, SECRET, "9001"))

    def test_settings_name_an_https_origin_a_database_a_login_and_an_action(self):
        self.assertTrue(odoo.valid_settings(SETTINGS))
        self.assertTrue(odoo.valid_settings(SETTINGS | {"url": "https://odoo.example.invalid:65535", "job_user": 40}))
        for change in [
            {"url": "http://odoo.example.invalid"},
            {"url": "https://odoo.example.invalid/"},
            {"url": "https://odoo.example.invalid:65536"},
            {"url": "https://odoo.example.invalid:0"},
            {"url": "https://user@odoo.example.invalid"},
            {"url": "https://odoo.example.invalid?x"},
            {"database": ""},
            {"login": "a b"},
            {"action_id": "89"},
            {"action_id": True},
            {"action_id": 0},
            {"extra": 1},
            *({"job_user": user} for user in (0, -1, 1 << 31, 40.0, "40", True, None, [40])),
        ]:
            with self.subTest(change=change):
                self.assertFalse(odoo.valid_settings(SETTINGS | change))
        self.assertFalse(odoo.valid_settings({}))
