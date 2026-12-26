"""The `ansible.microsoft.ad` adapter: its structure rules, and the real pinned Ansible on local stub modules."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from infra_workflow import ansible_ad, galaxy, redaction
from infra_workflow.ansible_ad import MicrosoftAD
from infra_workflow.contracts import Rejected
from infra_workflow.opentofu import ToolFailure

INVENTORY = """\
all:
  hosts:
    dc:
      ansible_connection: local
      ansible_python_interpreter: "{{ ansible_playbook_python }}"
"""
PLAY = "- hosts: all\n  gather_facts: false\n  tasks:\n"
# Changes nothing: it reports the given text as its diff, and writes `log` only when it is not in check mode.
STUB = """\
from ansible.module_utils.basic import AnsibleModule
module = AnsibleModule(
    dict(text=dict(type="raw"), log=dict(), note=dict(), password=dict(no_log=True),
         changed=dict(type="bool", default=True), fail=dict(type="bool", default=False)),
    supports_check_mode=True,
)
if module.params["log"] and not module.check_mode:
    with open(module.params["log"], "a") as stream:
        stream.write("applied")
if module.params["fail"]:
    module.fail_json(msg="denied: %s" % module.params["text"])
after = {"text": module.params["text"], "password": module.params["password"]}
module.exit_json(changed=module.params["changed"], fact="fact-stays-in-the-job", diff=dict(before={}, after=after))
"""
UNSUPPORTED = """\
from ansible.module_utils.basic import AnsibleModule
AnsibleModule({}).exit_json(changed=True)
"""
# What ansible.windows.win_powershell returns for a script it cannot check: a change, not a skip.
SCRIPT = """\
from ansible.module_utils.basic import AnsibleModule
AnsibleModule({}, supports_check_mode=True).exit_json(changed=True, msg="skipped, running in check mode")
"""
LOGIN, INPUT, NUMBER = "login {{ 3 + 3 }} password", 'it\'s "{{ 3 + 3 }}"\tpassword', 8812345678


class DiscoveryTests(unittest.TestCase):
    def discover(self, files, executable=()):
        with tempfile.TemporaryDirectory() as area:
            for name, body in files.items():
                path = Path(area, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body)
                path.chmod(0o755 if name in executable else 0o644)
            return MicrosoftAD.discover(Path(area))

    def test_the_documented_layout_leaves_the_providers_to_the_signed_scope(self):
        files = {
            "inventory.yml": INVENTORY,
            "group_vars/all": "ou: OU=Managed,DC=example,DC=com",
            "host_vars/dc.yml": "secret: !unsafe '{{ literal }}'",
            "roles/groups/tasks/main.yml": "# check_mode: false is refused\n- {name: One, stub: {}, check_mode: true}",
            "roles/groups/templates/note.j2": "{% if ou %}{{ ou }}{% endif %}",
        }
        for playbook in ("playbook.yml", "site.yml"):
            with self.subTest(playbook):
                self.assertIsNone(self.discover(files | {playbook: PLAY + "    - {name: One, stub: {}}"}))

    def test_a_stack_needs_one_playbook_and_a_static_inventory(self):
        for files in [
            {"inventory.yml": INVENTORY},
            {"playbook.yml": PLAY},
            {"inventory.yml": INVENTORY, "playbook.yml": PLAY, "site.yml": PLAY},
        ]:
            with self.subTest(list(files)), self.assertRaisesRegex(Rejected, "stack needs"):
                self.discover(files)

    def test_what_would_change_the_tool_or_hide_an_effect_is_refused(self):
        refused = {
            "ansible.cfg": ("[defaults]", "Ansible configuration"),
            "collections/requirements.yml": ("", "plugins or collections"),
            "roles/one/library/mine.py": ("", "plugins or collections"),
            "roles/one/module_utils/mine.py": ("", "plugins or collections"),
            "filter_plugins/mine.py": ("", "plugins or collections"),
            "group_vars/all.yml": ("key: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  00", "Vault"),
            "roles/one/tasks/main.yml": ("- {stub: {}, check_mode: false}", "check_mode"),
            "roles/one/tasks/dynamic.yaml": ('- {stub: {}, check_mode: "{{ on }}"}', "check_mode"),
            "roles/one/handlers/main.yml": ("- {stub: {}, when: not ansible_check_mode}", "ansible_check_mode"),
            "group_vars/dc": ("real: '{{ not ansible_diff_mode }}'", "ansible_diff_mode"),
            "host_vars/dc.example.com": ("check_mode: false", "check_mode"),
            "tasks/loud.YML": ("- {stub: {}, check_mode: false}", "check_mode"),
            "tasks/broken.yml": ("- {", "unreadable YAML"),
            "files/run.sh": ("", "executable"),
        }
        for name, (body, problem) in refused.items():
            files = {"inventory.yml": INVENTORY, "playbook.yml": PLAY, name: body}
            with self.subTest(name), self.assertRaisesRegex(Rejected, problem):
                self.discover(files, executable={"files/run.sh"})


class PlaybookTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(redaction, "_secrets", set()))
        redaction.protect_credentials({"AD_PASSWORD": LOGIN})
        redaction.protect_tree({"password": INPUT})
        library = self.root / "library"
        library.mkdir()
        for name, body in {"stub": STUB, "unsupported": UNSUPPORTED, "win_powershell": SCRIPT}.items():
            (library / f"{name}.py").write_text("#!/usr/bin/python\n" + body)
        source = self.root / "source"
        source.mkdir()
        (source / "inventory.yml").write_text(INVENTORY)
        (source / "playbook.yml").write_text(PLAY)
        environment = {name: os.environ[name] for name in ("PATH", "HOME", "RUNNER_TEMP") if name in os.environ}
        self.stack = MicrosoftAD(
            source, self.root / "work", environment | {"ANSIBLE_LIBRARY": str(library), "AD_PASSWORD": LOGIN}
        )
        self.stack.set_inputs({"password": INPUT, "number": NUMBER})
        self.stack.initialize()

    def write(self, *tasks):
        (self.stack.directory / "playbook.yml").write_text(PLAY + "".join(f"    - {task}\n" for task in tasks))

    def preview(self, *tasks):
        self.write(*tasks)
        self.stack.plan.unlink(missing_ok=True)
        return self.stack.preview()

    def test_a_preview_shows_each_effect_and_no_secret(self):
        preview = self.preview(
            "{name: Login, stub: {text: \"{{ lookup('ansible.builtin.env', 'AD_PASSWORD') }}\", note: argument-stays}}",
            '{name: Input, stub: {text: ["{{ project_inputs.password }}", "{{ project_inputs.number }}"]}}',
            '{name: "Loop {{ project_inputs.password }}", stub: {text: "{{ item }}"}, loop: [a, b], when: item == "a"}',
            '{name: Quoted, stub: {changed: false}, loop: [{secret: "{{ project_inputs.password }}"}]}',
            "{name: Hidden, stub: {text: anything}, no_log: true}",
            "{name: Hidden loop, stub: {changed: '{{ item == 1 }}'}, loop: [1, 2], no_log: true}",
            "{name: Note, debug: {msg: Check mode not required}}",
            "{name: Same, stub: {changed: false}}",
            "{name: Never, stub: {}, when: false}",
            "{name: Nobody, stub: {}, loop: []}",
        )
        entries = preview["effects"]["resources"]
        self.assertEqual(
            [(entry["address"], entry["actions"], entry.get("skipped", False)) for entry in entries],
            [
                ("dc: Login", ["update"], False),
                ("dc: Input", ["update"], False),
                ("dc: Loop [redacted] [a]", ["update"], False),
                ("dc: Loop [redacted] [b]", ["no-op"], True),
                ("dc: Quoted [{'secret': '[redacted]'}]", ["no-op"], False),
                ("dc: Hidden", ["update"], False),
                ("dc: Hidden loop [0]", ["update"], False),
                ("dc: Hidden loop [1]", ["no-op"], False),
                ("dc: Note", ["no-op"], False),
                ("dc: Same", ["no-op"], False),
                ("dc: Never", ["no-op"], True),
                ("dc: Nobody", ["no-op"], True),
            ],
        )
        self.assertEqual((entries[0]["type"], entries[0]["source"]), ("stub", "playbook.yml:4"))
        self.assertEqual(entries[0]["diff"]["after"]["text"], "[redacted]")
        self.assertEqual(entries[1]["diff"]["after"]["text"], ["[redacted]", "[redacted]"])
        self.assertEqual(entries[2]["diff"]["after"]["text"], "a")
        self.assertNotIn("diff", entries[5])
        self.assertEqual(preview["status"], "changes")
        self.assertEqual(preview["limitations"][0], ansible_ad.ADVISORY)
        self.assertRegex(preview["limitations"][1], "^2 changes show no diff")
        # The record that is approved and sealed says the same, and nothing else of the results.
        self.assertEqual(json.loads(self.stack.plan.read_bytes()), preview)
        self.assertLessEqual(set().union(*entries), {"address", "type", "source", "actions", "skipped", "diff"})
        for private in ("argument-stays", "fact-stays", "not required", str(NUMBER), "3 + 3"):
            self.assertNotIn(private, json.dumps(entries))
        self.assertEqual(stat.S_IMODE(self.stack.inputs.stat().st_mode), 0o600)
        self.assertEqual(self.preview("{name: Same, stub: {changed: false}}")["status"], "no_changes")

    def test_a_preview_that_cannot_show_every_effect_is_refused(self):
        for reason, tasks in {
            "check mode skipped.*dc: Module": ["{name: Module, unsupported: {}}"],
            "check mode skipped.*dc: Looped": ["{name: Looped, unsupported: {}, loop: [a, b], when: item == 'a'}"],
            "check mode skipped.*dc: Raw": ["{name: Raw, raw: echo}"],
            "check mode skipped.*dc: Mixed": [
                "{name: Mixed, command: {cmd: echo, creates: \"{{ '/' if item == 'a' else omit }}\"}, loop: [a, b]}"
            ],
            "check mode skipped.*dc: Script": ["{name: Script, win_powershell: {}}"],
            "check mode skipped.*dc: Quiet": ["{name: Quiet, win_powershell: {}, no_log: true}"],
            "check mode skipped.*dc: Partly": [
                "{name: Partly, win_powershell: {}, loop: [a], no_log: \"{{ item == 'a' }}\"}"
            ],
            "check mode skipped.*dc: Unknown": ["{name: Unknown, unsupported: {}, no_log: true}"],
            "ignored or rescued: dc: Ignored: denied: x": [
                "{name: Ignored, stub: {fail: true, text: x}, ignore_errors: true}"
            ],
            "ignored or rescued: dc: Saved": [
                "{block: [{name: Saved, stub: {fail: true}}], rescue: [{name: After, stub: {}}]}"
            ],
            "ran no task": ["{meta: noop}"],
        }.items():
            with self.subTest(reason), self.assertRaisesRegex(Rejected, reason):
                self.preview(*tasks)
            self.assertFalse(self.stack.plan.exists())

    def test_apply_runs_the_playbook_again_and_reports_what_it_did(self):
        log = self.root / "log"
        self.write(f"{{name: One, stub: {{log: {log}}}}}", "{name: Two, stub: {changed: false}}")
        with self.assertRaisesRegex(Rejected, "approved preview"):
            self.stack.apply()
        self.stack.preview()
        self.assertFalse(log.exists())
        self.stack.apply()
        self.assertEqual(log.read_text(), "applied")
        self.assertEqual(
            self.stack.resources(),
            [
                {"address": "dc: One", "type": "stub", "actions": ["update"]},
                {"address": "dc: Two", "type": "stub", "actions": ["no-op"]},
            ],
        )

    def test_a_failed_apply_names_the_failure_without_secrets_and_keeps_what_was_done(self):
        self.stack.plan.write_text("{}")
        self.write(
            "{name: One, stub: {}}",
            '{name: Two, stub: {fail: "{{ item == \'b\' }}", text: ["{{ project_inputs.password }}"]}, loop: [a, b]}',
        )
        with self.assertRaises(ToolFailure) as failure:
            self.stack.apply()
        self.assertEqual(failure.exception.diagnostic, {"stage": "ansible", "exit_code": 2})
        self.assertEqual(failure.exception.detail, "dc: Two [b]: denied: ['[redacted]']")
        self.assertIn(failure.exception.detail, str(failure.exception))
        self.assertEqual(
            [(entry["address"], entry["actions"]) for entry in self.stack.resources()],
            [("dc: One", ["update"]), ("dc: Two [a]", ["update"]), ("dc: Two [b]", ["failed"])],
        )
        # Ansible refuses this one before it runs anything, so there is no result to read.
        self.write("{name: Three, no_such_module: {}}")
        with self.assertRaisesRegex(ToolFailure, "couldn't resolve module/action 'no_such_module'"):
            self.stack.apply()
        with self.assertRaisesRegex(ToolFailure, "no readable result"):
            self.stack.resources()

    def test_an_unreachable_domain_controller_and_an_unknown_host_fail(self):
        (self.stack.directory / "inventory.yml").write_text(
            "all: {hosts: {dc: {ansible_connection: psrp, ansible_host: 127.0.0.1, ansible_port: 1, "
            "ansible_user: preview, ansible_password: \"{{ lookup('ansible.builtin.env', 'AD_PASSWORD') }}\"}}}"
        )
        with self.assertRaisesRegex(ToolFailure, "exit 4.*dc: One: .*Failed to connect to the host via PSRP"):
            self.preview("{name: One, microsoft.ad.user: {name: example}}")
        (self.stack.directory / "playbook.yml").write_text("- {hosts: other, tasks: []}")
        with self.assertRaisesRegex(ToolFailure, "Could not match supplied host pattern"):
            self.stack.preview()

    def test_the_pinned_collections_resolve(self):
        plugins = {
            "module": {"microsoft.ad.user", "microsoft.ad.group", "microsoft.ad.ou", "ansible.windows.win_powershell"},
            "callback": {"ansible.posix.json"},
        }
        for kind, names in plugins.items():
            listed = subprocess.check_output(
                [self.stack.tool / "bin/ansible-doc", "--json", "--type", kind, *sorted(names)],
                env=self.stack.env,
                stderr=subprocess.DEVNULL,
            )
            self.assertEqual(set(json.loads(listed)), names)


class ToolTests(unittest.TestCase):
    def test_the_installer_gets_no_login_and_a_changed_collection_is_refused(self):
        with tempfile.TemporaryDirectory() as area, ExitStack() as patches:
            Path(area, "source").mkdir()
            stack = MicrosoftAD(Path(area, "source"), Path(area, "work"), {"PATH": "/bin", "AD_PASSWORD": LOGIN})
            install = patches.enter_context(patch.object(ansible_ad, "command"))
            urlopen = patches.enter_context(patch.object(galaxy, "urlopen"))
            urlopen.return_value.__enter__.return_value.read = lambda _: b"another archive"
            with self.assertRaisesRegex(Rejected, "microsoft.ad collection digest differs"):
                stack.initialize()
            self.assertEqual(set(install.call_args.args[2]), {"PATH", "UV_PROJECT_ENVIRONMENT"})
            self.assertFalse((stack.scratch / "collections").exists())

    def test_a_result_without_its_host_counts_is_unreadable(self):
        record = {"task": {"name": "One", "path": "/stack/playbook.yml:1"}, "hosts": {"dc": {"action": "stub"}}}
        report = {"plays": [{"tasks": [record]}], "stats": {}}
        with self.assertRaises(LookupError):
            ansible_ad.Run(json.dumps(report), "/stack")
        counts = dict.fromkeys(["failures", "unreachable", "ignored", "rescued"], 0)
        report["stats"] = {"dc": counts}
        self.assertFalse(ansible_ad.Run(json.dumps(report), "/stack").failed)
        report["stats"] = {"dc": counts | {"ignored": 1}}
        self.assertTrue(ansible_ad.Run(json.dumps(report), "/stack").failed)
        for malformed in (None, False, 0.0, "0"):
            report["stats"] = {"dc": counts | {"failures": malformed}}
            with self.subTest(malformed), self.assertRaises(ValueError):
                ansible_ad.Run(json.dumps(report), "/stack")

    def test_an_input_key_cannot_carry_a_template_and_is_not_quoted(self):
        with self.assertRaises(Rejected) as refusal:
            ansible_ad.literal({"users": [{"{{ private }}": 1}]})
        self.assertNotIn("private", str(refusal.exception))

    def test_a_login_other_than_a_directory_account_is_refused(self):
        with tempfile.TemporaryDirectory() as area:
            for env, tokens in [
                ({"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "capability"}, None),
                ({"GITHUB_TOKEN": "token"}, None),
                ({}, dict),
            ]:
                with self.subTest(env=env), self.assertRaisesRegex(Rejected, "only `env` logins"):
                    MicrosoftAD(area, Path(area, "work"), env, tokens=tokens)


if __name__ == "__main__":
    unittest.main()
