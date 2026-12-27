"""The `odoo` adapter: its rules, and the real pinned stateman against a stand-in for Odoo's JSON-RPC."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from typing import cast
import unittest
from unittest.mock import patch

from infra_workflow import odoo, redaction, runtime, sops, state_codec
from infra_workflow.contracts import Rejected, encoded
from infra_workflow.odoo import Odoo
from infra_workflow.opentofu import ToolFailure, process_environment, run_failure

KEY, INPUT, NUMBER, AUTHORED = "issued-key-of-erp", "input-of-erp", 73519284, "authored-password"
RESOURCES = """\
import { lookup, resource } from '@godoo-dev/stateman';
import { mark } from './lib/mark';

console.log('printed by a definition');
const secret: string = process.env.PROJECT_INPUT_password ?? 'no input';
const pin = Number(process.env.PROJECT_INPUT_pin);
export const records = [
  resource('ir.mail_server', 'example.mail', { name: mark('Mail'), smtp_pass: 'AUTHORED', note: `${secret} ${pin}` }),
  resource('res.partner', 'example.partner', { name: 'Partner', number: pin }, { dependsOn: ['example.mail'] }),
  resource('res.partner', 'example.known', { _ref: lookup('res.partner', { name: 'Known' }), number: 5 }),
];
""".replace("AUTHORED", AUTHORED)


class FakeOdoo(BaseHTTPRequestHandler):
    """Enough of Odoo 18 for stateman to plan and apply records; every model call is kept in `server.calls`."""

    MODELS = {
        "res.partner": {"name": "char", "number": "integer"},
        "ir.mail_server": {"name": "char", "smtp_pass": "char", "note": "char"},
        "ir.model.data": {"module": "char", "name": "char", "model": "char", "res_id": "integer"},
        "ir.module.module": {"name": "char", "state": "selection", "dependencies_id": "one2many"},
    }

    @property
    def odoo(self):
        return cast("OdooServer", self.server)

    def answer(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.odoo.redirect:
            self.send_response(307)
            self.send_header("Location", self.odoo.redirect)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        answer = {"jsonrpc": "2.0", "id": request["id"]}
        params = request["params"]
        if self.path.endswith("/version_info"):
            answer["result"] = {"server_version": "18.0"}
        elif params["service"] == "common":
            answer["result"] = 34 if params["args"] == ["example", "admin@example.com", KEY] else False
        else:
            *login, model, method, arguments, options = params["args"]
            assert login == ["example", 34, KEY]
            self.odoo.calls.append((model, method, options.get("context")))
            methods = {"fields_get": self.fields_get, "search_read": self.search_read}
            methods |= {"create": self.create, "web_save": self.web_save}
            try:
                answer["result"] = methods[method](model, *arguments, **options)
            except ValueError as error:
                data = {"name": self.odoo.refusal, "message": str(error)}
                answer["error"] = {"code": 200, "message": "Odoo Server Error", "data": data}
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def fields_get(self, model, *_, **__):
        related = {"dependencies_id": {"relation": "ir.module.module.dependency"}}
        return {
            name: {"type": kind, "store": True} | related.get(name, {}) for name, kind in self.MODELS[model].items()
        }

    def search_read(self, model, domain, fields=(), **_):
        def matches(row):
            return all(
                row.get(name) == value if sign == "=" else row.get(name) in value for name, sign, value in domain
            )

        return [{name: row.get(name, False) for name in {"id", *fields}} for row in self.rows(model) if matches(row)]

    def create(self, model, values, **_):
        return self.web_save(model, [], values)[0]["id"]

    def web_save(self, model, ids, values, **_):
        if model == self.odoo.refused:
            raise ValueError(f"cannot save\n{json.dumps(values)}")
        rows = self.rows(model)
        row = next((row for row in rows if row["id"] in ids), None)
        if row is None:
            row = {"id": len(rows) + 1}
            rows.append(row)
        row.update(values)
        return [{"id": row["id"]}]

    def rows(self, model):
        return self.odoo.records.setdefault(model, [])


class OdooServer(ThreadingHTTPServer):
    def __init__(self):
        methods = {"do_POST": FakeOdoo.answer, "log_message": lambda *arguments: None}
        super().__init__(("127.0.0.1", 0), type("Handler", (FakeOdoo,), methods))
        self.calls: list[tuple] = []
        self.refused: str | None = None
        self.refusal = "odoo.exceptions.ValidationError"
        self.redirect: str | None = None
        self.records = {
            "res.partner": [{"id": 1, "name": "Known", "number": 5}],
            "ir.module.module": [{"id": 1, "name": "base", "state": "installed", "dependencies_id": []}],
        }
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}"

    def writes(self):
        return [call[:2] for call in self.calls if call[1] not in {"fields_get", "search_read"}]


class Case(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stack = self.root / "stack"
        # What one test registers must not redact another's output.
        self.enterContext(patch.object(redaction, "_secrets", set()))

    def write(self, name, body="", stack=None):
        path = (stack or self.stack) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path


class StructureTests(Case):
    def test_definitions_lie_in_the_stack_directory_or_in_odoo_resources(self):
        accepted = [
            ["main.ts"],
            ["main.mjs", "lib/helper.ts", "content/page.md", "options.json", "tsconfig.json"],
            ["odoo-resources/main.ts", "odoo-resources/lib/helper.js", "types.d.ts", ".tool.mjs", "options.json"],
        ]
        refused = {
            "needs a .ts or .mjs": [
                ["notes.md"],
                [".main.ts"],
                ["main.js"],
                ["types.d.ts"],
                ["lib/main.ts"],
                ["odoo-resources/a.md"],
            ],
            "not in both": [["main.ts", "odoo-resources/b.ts"], ["main.js", "odoo-resources/sub/b.mts"]],
            "options.json of an odoo stack must be a file": [["main.ts", "options.json/x.json"]],
            "must be a directory": [["main.ts", "odoo-resources"]],
            "must not contain": [
                ["main.ts", name]
                for name in (
                    "node_modules/@godoo-dev/stateman/index.js",
                    "lib/node_modules/x.js",
                    "package.json",
                    "lib/package.json",
                    "recovery.json",
                    "recovery.json.lock",
                    "connection.mjs",
                    "lib/connection.ts",
                )
            ],
        }
        cases = [(names, None) for names in accepted]
        cases += [(names, message) for message, group in refused.items() for names in group]
        for number, (names, message) in enumerate(cases):
            stack = self.root / str(number)
            for name in names:
                self.write(name, stack=stack)
            with self.subTest(names=names):
                if message is None:
                    # No provider: a scope that lists one for the stack is refused.
                    self.assertEqual(Odoo.discover(stack), [])
                else:
                    with self.assertRaisesRegex(Rejected, message):
                        Odoo.discover(stack)

    def test_a_symlink_is_refused(self):
        self.write("main.ts")
        (self.stack / "shared").symlink_to(self.root)
        with self.assertRaisesRegex(Rejected, "must not contain shared"):
            Odoo.discover(self.stack)


class ReviewTests(Case):
    def test_operations_become_reviewable_changes_without_secrets(self):
        redaction.protect("known-value", mask=False)
        redaction.protect("40417263", mask=False)

        def operation(kind, model="res.partner", values=None, **extra):
            return {"key": f"example.a:{kind}", "type": kind, "externalId": "example.a", "model": model} | {
                "values": values or {},
                **extra,
            }

        # (operation, expected part of its entry)
        cases = [
            (operation("create", values={"name": "A"}), {"actions": ["create"], "after": {"name": "A"}}),
            (operation("adopt", id=7), {"actions": ["no-op"], "importing": {"id": 7}, "id": 7}),
            (operation("delete", id=7), {"actions": ["delete"], "address": "example.a", "type": "res.partner"}),
            (operation("archive", id=7), {"actions": ["archive"]}),
            (
                operation("unlink", id=7, values={"ids": [[3, 9, 0]]}),
                {"actions": ["update"], "after": {"ids": [[3, 9, 0]]}},
            ),
            (
                operation("update", id=7, values={"api_key": "short"}, before={"api_key": "old", "name": "B"}),
                {"before": {"api_key": {"redacted": True}, "name": "B"}, "after": {"api_key": {"redacted": True}}},
            ),
            (
                operation("update", "ir.config_parameter", {"key": "mail.host", "value": "anything"}),
                {"after": {"key": "mail.host", "value": {"redacted": True}}},
            ),
            (
                operation("update", values={"smtp_pass": "", "token": False, "data": {"password": [12]}, "zero": 0}),
                {"after": {"smtp_pass": "", "token": False, "data": {"password": [{"redacted": True}]}, "zero": 0}},
            ),
            (
                operation("update", values={"code": 'x = "known-value"', "known-value": 1, "pin": 40417263}),
                {"after": {"code": 'x = "[redacted]"', "[redacted]": 1, "pin": "[redacted]"}},
            ),
            # Another record repeats what a field name marked as secret, before the review reaches that field.
            (operation("update", values={"note": "is only-secret-by-name"}), {"after": {"note": "is [redacted]"}}),
            (operation("update", values={"password": "only-secret-by-name"}), {}),
        ]
        found = odoo.changes({"operations": [case for case, _ in cases]})
        for (case, expected), entry in zip(cases, found, strict=True):
            with self.subTest(operation=case):
                self.assertEqual(entry["operation"], case["key"])
                self.assertEqual({key: entry[key] for key in expected}, expected)

    def test_failure_detail_names_the_cause_on_one_scrubbed_line(self):
        redaction.protect("known-value", mask=False)
        refused = {"operation": {"key": "example.a:record"}, "status": "failed", "message": "no\n\tknown-value\x07"}
        cases = [
            ({"results": [refused, {"status": "skipped"}]}, "", r"^example.a:record: no \[redacted\]$"),
            ({"results": [], "drift": {"operations": [{"key": "example.b:update"}]}}, "", "still differs.*example.b"),
            ({"results": [], "verificationError": {"code": "RECOVERY_TARGET"}}, "", r"not be read back \(RECOVERY_T"),
            ({"results": [], "verificationError": {}}, "", r"not be read back \(ERROR\)"),
            ({}, 'printed known-value\n{"code": "STALE_PLAN", "message": "changed"}\n', "^STALE_PLAN: changed$"),
            ({}, "printed known-value\n", "^no readable result$"),
        ]
        for result, stderr, expected in cases:
            with self.subTest(expected=expected):
                failure = run_failure("stateman apply", "odoo", 1, odoo.failure_details(result, stderr))
                self.assertRegex(failure.detail, expected)
                self.assertTrue(failure.detail.isprintable())
                self.assertNotIn("known-value", str(failure))

    def test_project_inputs_need_variable_names(self):
        self.write("main.ts")
        for values in ({"not-a-name": "x"}, {"": "x"}, ["x"]):
            with self.subTest(values=values), self.assertRaisesRegex(Rejected, "require variable names"):
                Odoo(self.stack, Path(tempfile.mkdtemp(dir=self.root)), {}).set_inputs(values)


@unittest.skipUnless(shutil.which("npm") and shutil.which("age-keygen"), "Node.js and age required")
class StatemanTests(Case):
    def setUp(self):
        super().setUp()
        self.server = OdooServer()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        raw = subprocess.check_output(["age-keygen"], stderr=subprocess.DEVNULL, text=True)
        self.identity = next(line for line in raw.splitlines() if line.startswith("AGE-SECRET-KEY-"))
        self.recipient = runtime.derive_age_recipient(self.identity)
        self.sops = shutil.which("sops") or sops.binary(self.root / "tools")
        self.write("lib/mark.ts", "export const mark = (name: string) => name + ' server';")
        self.write("main.ts", RESOURCES)

    def adapter(self, journal=None):
        """The stack's tool as the Executor prepares it, from an encrypted journal."""
        login = odoo.environment(
            {"url": self.server.url, "database": "example", "login": "admin@example.com", "api_key": KEY}
        )
        redaction.protect_credentials(login)
        Odoo.discover(self.stack)
        environment = process_environment(dict(os.environ)) | login
        instance = Odoo(self.stack, Path(tempfile.mkdtemp(dir=self.root)) / "work", environment)
        if journal is not None:
            assert instance.state_file is not None
            instance.state_file.write_bytes(Odoo.decrypt_state(self.sops, journal, self.identity))
        instance.set_inputs({"password": INPUT, "pin": NUMBER})
        instance.initialize()
        return instance

    def journal(self, instance):
        return instance.encrypt_state(self.sops, instance.state_file.read_bytes(), [self.recipient])

    def approved(self, instance, journal=None):
        """The apply job's adapter, with the plan of the preview job's."""
        sealed = instance.seal_plan(self.sops, self.recipient)
        self.assertEqual(state_codec.sops_recipients(sealed), {self.recipient})
        self.assert_no_secret(sealed)
        applying = self.adapter(journal)
        applying.open_plan(sealed, self.sops, self.identity)
        return applying

    def receipts(self, instance):
        return [(receipt["externalId"], receipt["state"]) for receipt in json.loads(instance.state_file.read_bytes())]

    def assert_no_secret(self, data):
        for secret in (KEY, INPUT, str(NUMBER), AUTHORED, "admin@example.com", self.server.url, "127.0.0.1"):
            self.assertNotIn(secret.encode(), data)

    def test_a_plan_is_applied_once_and_its_journal_carries_over(self):
        self.write("options.json", '{"requiredAddons": ["base"], "context": {"lang": "en_US"}}')
        planning = self.adapter()
        preview = planning.preview()
        self.assertEqual(self.server.writes(), [])
        self.assertIn(("res.partner", "search_read", {"lang": "en_US", "active_test": False}), self.server.calls)
        self.assertIn("ir.module.module", {call[0] for call in self.server.calls})
        self.assertEqual((preview["status"], preview["limitations"]), ("changes", []))
        review = {entry["operation"]: entry for entry in preview["effects"]["resources"]}
        self.assertEqual(
            {key: entry["actions"] for key, entry in review.items()},
            {
                "example.mail:record": ["create"],
                "example.partner:record": ["create"],
                "example.known:record": ["no-op"],
            },
        )
        self.assertEqual(
            review["example.mail:record"]["after"],
            {"name": "Mail server", "smtp_pass": {"redacted": True}, "note": "[redacted] [redacted]"},
        )
        self.assertEqual(review["example.known:record"]["importing"], {"id": 1})
        self.assert_no_secret(encoded(preview))

        applying = self.approved(planning)
        # Nothing evaluates the definitions again.
        for path in applying.directory.rglob("*.ts"):
            path.write_text("throw new Error('evaluated')")
        applying.apply()
        self.assertEqual(self.server.records["ir.mail_server"][0]["smtp_pass"], AUTHORED)
        self.assertEqual(self.server.records["ir.mail_server"][0]["note"], f"{INPUT} {NUMBER}")
        self.assertEqual(
            applying.resources(),
            [
                {"address": "example.known", "type": "res.partner", "id": 1},
                {"address": "example.mail", "type": "ir.mail_server", "id": 1},
                {"address": "example.partner", "type": "res.partner", "id": 2},
            ],
        )
        self.assertEqual(applying.outputs(), {})
        # Stateman 0.4.3 also recorded the user, here another one than `odoo_user` names now.
        receipts = json.loads(applying.state_file.read_bytes())
        for receipt in receipts:
            receipt["target"]["uid"] = 99
        applying.state_file.write_text(json.dumps(receipts))
        journal = self.journal(applying)
        self.assert_no_secret(journal)

        again = self.adapter(journal)
        self.assertEqual(self.receipts(again), [("example.mail", "complete"), ("example.partner", "complete")])
        self.server.calls.clear()
        self.assertEqual((again.preview()["status"], self.server.writes()), ("no_changes", []))

    def failed_apply(self):
        """The adapter of an apply whose second creation failed, after the first was saved."""
        planning = self.adapter()
        planning.preview()
        applying = self.approved(planning)
        self.server.refused = "res.partner"
        with self.assertRaisesRegex(
            ToolFailure, r"stateman apply failed .*example.partner:record: cannot save"
        ) as raised:
            applying.apply()
        self.assertEqual(raised.exception.diagnostic, {"stage": "odoo", "exit_code": 1})
        self.assert_no_secret(str(raised.exception).encode())
        self.server.refused = None
        return applying

    def test_a_refused_record_fails_the_apply_and_is_created_once_its_definition_is_corrected(self):
        failed = self.failed_apply()
        self.assertEqual(self.receipts(failed), [("example.mail", "complete"), ("example.partner", "refused")])
        main = self.stack / "main.ts"
        main.write_text(main.read_text().replace("name: 'Partner'", "name: 'Corrected'"))
        journal = self.journal(failed)
        planning = self.adapter(journal)
        actions = {entry["operation"]: entry["actions"] for entry in planning.preview()["effects"]["resources"]}
        self.assertEqual(actions["example.partner:record"], ["create"])
        self.assertNotIn("example.mail:record", actions)
        applying = self.approved(planning, journal)
        applying.apply()
        self.assertEqual([row["name"] for row in self.server.records["res.partner"]], ["Known", "Corrected"])
        self.assertEqual(self.receipts(applying), [("example.mail", "complete"), ("example.partner", "complete")])

    def test_no_later_run_repeats_a_creation_whose_outcome_is_unknown(self):
        self.server.refusal = "builtins.RuntimeError"
        failed = self.failed_apply()
        self.assertEqual(self.receipts(failed), [("example.mail", "complete"), ("example.partner", "pending")])
        # What a definition prints does not stand in for the reason.
        main = self.stack / "main.ts"
        main.write_text(main.read_text().replace("'printed by a definition'", """'{"results": [1]}'"""))
        blocked = self.adapter(self.journal(failed))
        with self.assertRaisesRegex(ToolFailure, "RECOVERY_REQUIRED: Uncertain create for example.partner"):
            blocked.preview()

    def test_the_connection_writes_only_in_apply_follows_no_redirect_and_cannot_be_replaced(self):
        # A path mapping of the stack's own; stateman would follow one it found in its working directory.
        self.write(".other/client.ts", "throw new Error('replaced');")
        mapping = {"compilerOptions": {"paths": {"@godoo-dev/client": ["./.other/client.ts"]}}}
        self.write("tsconfig.json", json.dumps(mapping))
        self.write("main.ts", "export {};")
        instance = self.adapter()
        self.assertEqual(instance.preview()["status"], "no_changes")
        script = """
            const { default: connection } = await import(process.argv[1]);
            const attempts = [
              ['res.partner', 'create', [{ name: 'New' }]],
              ['res.partner', 'web_save', [[], { name: 'New' }], { specification: {} }, { safetyLevel: 'READ' }],
            ];
            for (const attempt of attempts) {
              const call = connection.client.call(...attempt);
              console.log(await call.then(() => 'sent', error => error.message));
            }
        """

        def attempt(**extra):
            command = ["node", "--input-type=module", "-e", script, (instance.scratch / "connection.mjs").as_uri()]
            return subprocess.run(
                command, cwd=instance.scratch, env=instance.env | extra, capture_output=True, text=True, timeout=60
            )

        refused = attempt().stdout.splitlines()
        self.assertEqual(len(refused), 2)
        for line, method in zip(refused, ("create", "web_save"), strict=True):
            self.assertIn(f"a preview only reads: res.partner.{method} was not sent", line)
        self.assertEqual(self.server.writes(), [])
        self.assertEqual(attempt(INFRA_ODOO_WRITES="true").stdout.splitlines(), ["sent", "sent"])

        elsewhere = OdooServer()
        self.addCleanup(elsewhere.server_close)
        self.addCleanup(elsewhere.shutdown)
        self.server.redirect = elsewhere.url + "/jsonrpc"
        with self.assertRaisesRegex(ToolFailure, "stateman plan failed .*Failed to authenticate"):
            instance.preview()


if __name__ == "__main__":
    unittest.main()
