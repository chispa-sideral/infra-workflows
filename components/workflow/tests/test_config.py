import json
import unittest

from infra_workflow.config import ReviewerAdapterConfig, TailscaleConfig, load_config, parse_settings
from infra_workflow.contracts import Rejected

SIGNERS = b'signer namespaces="infra-workflows-scope" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey\n'


class _FakeStore:
    state_repository = "example/infra-state"

    def __init__(self, files):
        self._files = files

    def read_config(self, commit=""):
        return commit or ("e" * 40), dict(self._files)


class TailscaleSettingsTests(unittest.TestCase):
    base = {"oauth_client_id": "client-123", "tags": ["tag:ci", "tag:build-2"]}

    def parse(self, block):
        return parse_settings(json.dumps({"tailscale": block}))[-1]

    def test_optional_block_and_generated_audience(self):
        for raw in [None, b"{}"]:
            self.assertIsNone(parse_settings(raw)[-1])
        self.assertEqual(
            self.parse(self.base),
            TailscaleConfig("client-123", ("tag:ci", "tag:build-2"), "api.tailscale.com/client-123", None),
        )

    def test_custom_audience_and_exit_addresses(self):
        for node in ["100.64.1.1", "fd7a:115c:a1e0::1", "egress", "node-2.example.ts.net."]:
            with self.subTest(node=node):
                self.assertEqual(
                    self.parse(self.base | {"exit_node": node, "audience": "my:aud"}),
                    TailscaleConfig("client-123", ("tag:ci", "tag:build-2"), "my:aud", node),
                )

    def test_malformed_block_rejected(self):
        for block in [None, [], {}, {"tags": ["tag:ci"]}, {"oauth_client_id": "id"}, self.base | {"args": "--foo"}]:
            with self.subTest(block=block), self.assertRaises(Rejected):
                self.parse(block)

    def test_invalid_field_values_rejected(self):
        for field, values in {
            "oauth_client_id": [None, "", "a b", "a\nb", "-a", "a?b"],
            "tags": ["tag:ci", [], [None], ["ci"], ["tag:9"], ["tag:a_b"], ["tag:a,tag:b"], ["tag:a\n"]],
            "audience": [None, "", "a b", "a\nb", "a\x00b"],
            "exit_node": [
                None,
                "",
                "-node",
                "a\nb",
                "a b",
                "node..ts.net",
                "8.8.8.8",
                "100.64.0.999",
                "::1",
                "fd7a:115c:a1e0::1%eth0",
                "node;id",
                "a" * 64,
            ],
        }.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(Rejected):
                    self.parse(self.base | {field: value})


class ReviewerSettingsTests(unittest.TestCase):
    def test_defaults_and_keyless_custom_endpoint_for_both_adapters(self):
        for raw in [None, b"{}"]:
            parsed = parse_settings(raw)
            self.assertEqual(
                (parsed.reviewer_adapter, parsed.reviewer_model, parsed.reviewer_base_url, parsed.reviewer_auth),
                ("claude", "", "", ""),
            )
            self.assertEqual(parsed.reviewer_allowed, ())
            self.assertEqual(parsed.reviewer_adapters, {})
        for adapter, url, expected in [
            ("claude", "https://llm.example.invalid/", "https://llm.example.invalid"),
            ("codex", "https://llm.example.invalid/v1/", "https://llm.example.invalid/v1"),
        ]:
            with self.subTest(adapter=adapter):
                raw = json.dumps(
                    {"reviewer": {"adapter": adapter, "model": "test-model", "base_url": url, "auth": "none"}}
                ).encode()
                parsed = parse_settings(raw)
                self.assertEqual(
                    (parsed.reviewer_adapter, parsed.reviewer_model, parsed.reviewer_base_url, parsed.reviewer_auth),
                    (adapter, "test-model", expected, "none"),
                )
                self.assertEqual(parsed.reviewer_adapters, {adapter: ReviewerAdapterConfig(expected, "none")})

    def test_custom_endpoint_fails_closed_without_explicit_keyless_auth(self):
        for reviewer in [
            {"adapter": "claude", "base_url": "https://llm.example.invalid"},
            {"adapter": "codex", "base_url": "https://llm.example.invalid/v1"},
            {"adapter": "claude", "auth": "none"},
            {"adapter": "codex", "auth": "none"},
            {"adapter": "codex", "base_url": "https://llm.example.invalid/v1", "auth": "api_key"},
            {"adapter": "claude", "base_url": "https://llm.example.invalid", "auth": ""},
            {"adapter": "codex", "auth": None},
        ]:
            with self.subTest(reviewer=reviewer), self.assertRaises(Rejected):
                parse_settings(json.dumps({"reviewer": reviewer}).encode())

    def test_invalid_base_url_rejected(self):
        for bad_url in [
            None,
            "",
            "http://llm.example.invalid/v1",
            "https://user:pass@llm.example.invalid/v1",
            "https://llm.example.invalid/v1?token=1",
            "https://llm.example.invalid/v1#frag",
            "https://llm.example.invalid/v1\nline",
            'https://llm.example.invalid/"v1"',
            "https://llm.example.invalid/v1\\x",
            "https://llm.example.invalid:bad/v1",
            "https://[::1/v1",
            "https:///v1",
        ]:
            with self.subTest(bad_url=bad_url), self.assertRaises(Rejected):
                parse_settings(
                    json.dumps({"reviewer": {"adapter": "codex", "base_url": bad_url, "auth": "none"}}).encode()
                )

    def test_load_config_excludes_reviewer_secret_file_in_keyless_mode(self):
        keyless_settings = json.dumps(
            {"reviewer": {"adapter": "codex", "base_url": "https://llm.example.invalid/v1", "auth": "none"}}
        ).encode()
        store = _FakeStore(
            {"allowed_signers": SIGNERS, "settings.json": keyless_settings, "reviewer.sops.json": b"encrypted"}
        )
        cfg = load_config(store, commit="a" * 40)
        self.assertEqual(cfg.config_commit, "a" * 40)
        self.assertEqual(cfg.reviewer_base_url, "https://llm.example.invalid/v1")
        self.assertEqual(cfg.reviewer_auth, "none")
        self.assertNotIn("reviewer.sops.json", cfg.files)

        default_store = _FakeStore({"allowed_signers": SIGNERS, "reviewer.sops.json": b"encrypted"})
        default_cfg = load_config(default_store)
        self.assertIn("reviewer.sops.json", default_cfg.files)

    def test_allowlist_and_per_adapter_endpoints_validation_and_resolution(self):
        settings = json.dumps(
            {
                "reviewer": {
                    "adapter": "claude",
                    "model": "claude-sonnet-5-5",
                    "allowed": [
                        {"adapter": "codex", "model": "gpt-5.4"},
                        {"adapter": "claude", "model": "claude-opus-5-5"},
                    ],
                    "adapters": {
                        "claude": {"base_url": "https://claude.example.invalid/", "auth": "none"},
                        "codex": {"base_url": "https://codex.example.invalid/v1/", "auth": "none"},
                    },
                }
            }
        ).encode()
        store = _FakeStore({"allowed_signers": SIGNERS, "settings.json": settings, "reviewer.sops.json": b"encrypted"})
        cfg = load_config(store)
        self.assertEqual(cfg.reviewer_base_url, "https://claude.example.invalid")
        self.assertEqual(cfg.reviewer_auth, "none")
        self.assertNotIn("reviewer.sops.json", cfg.files)
        self.assertEqual(
            cfg.resolve_reviewer(None),
            ("claude", "claude-sonnet-5-5", ReviewerAdapterConfig("https://claude.example.invalid", "none")),
        )
        self.assertEqual(
            cfg.resolve_reviewer({"adapter": "claude", "model": "claude-sonnet-5-5"}),
            ("claude", "claude-sonnet-5-5", ReviewerAdapterConfig("https://claude.example.invalid", "none")),
        )
        self.assertEqual(
            cfg.resolve_reviewer({"adapter": "claude", "model": "claude-opus-5-5"}),
            ("claude", "claude-opus-5-5", ReviewerAdapterConfig("https://claude.example.invalid", "none")),
        )
        self.assertEqual(
            cfg.resolve_reviewer({"adapter": "codex", "model": "gpt-5.4"}),
            ("codex", "gpt-5.4", ReviewerAdapterConfig("https://codex.example.invalid/v1", "none")),
        )
        for unauthorized in [
            {"adapter": "codex", "model": "gpt-4.1"},
            {"adapter": "claude", "model": "claude-haiku-5-5"},
        ]:
            with self.subTest(unauthorized=unauthorized), self.assertRaisesRegex(Rejected, "not authorized"):
                cfg.resolve_reviewer(unauthorized)

    def test_top_level_endpoint_applies_to_all_allowed_models_on_default_adapter(self):
        settings = json.dumps(
            {
                "reviewer": {
                    "adapter": "claude",
                    "model": "claude-sonnet-5-5",
                    "base_url": "https://llm.example.invalid",
                    "auth": "none",
                    "allowed": [{"adapter": "claude", "model": "claude-opus-5-5"}],
                }
            }
        ).encode()
        cfg = load_config(_FakeStore({"allowed_signers": SIGNERS, "settings.json": settings}))
        self.assertEqual(
            cfg.resolve_reviewer({"adapter": "claude", "model": "claude-opus-5-5"}),
            ("claude", "claude-opus-5-5", ReviewerAdapterConfig("https://llm.example.invalid", "none")),
        )

    def test_mixed_keyless_and_vendor_adapters_retain_reviewer_secret_file(self):
        settings = json.dumps(
            {
                "reviewer": {
                    "adapter": "claude",
                    "model": "claude-sonnet-5-5",
                    "allowed": [{"adapter": "codex", "model": "gpt-5.4"}],
                    "adapters": {
                        "claude": {"base_url": "https://claude.example.invalid", "auth": "none"},
                    },
                }
            }
        ).encode()
        cfg = load_config(
            _FakeStore({"allowed_signers": SIGNERS, "settings.json": settings, "reviewer.sops.json": b"encrypted"})
        )
        self.assertIn("reviewer.sops.json", cfg.files)
        self.assertEqual(
            cfg.resolve_reviewer({"adapter": "claude", "model": "claude-sonnet-5-5"})[2],
            ReviewerAdapterConfig("https://claude.example.invalid", "none"),
        )
        self.assertEqual(
            cfg.resolve_reviewer({"adapter": "codex", "model": "gpt-5.4"})[2],
            ReviewerAdapterConfig("", ""),
        )

    def test_invalid_allowlist_and_adapters_settings_rejected(self):
        for bad in [
            {"adapter": "claude", "allowed": "not-a-list"},
            {"adapter": "claude", "allowed": [{"adapter": "codex"}]},
            {"adapter": "claude", "allowed": [{"adapter": "codex", "model": ""}]},
            {
                "adapter": "claude",
                "allowed": [{"adapter": "codex", "model": "gpt-5.4", "base_url": "https://x.invalid"}],
            },
            {"adapter": "claude", "allowed": [{"adapter": "other", "model": "m"}]},
            {
                "adapter": "claude",
                "allowed": [{"adapter": "codex", "model": "gpt-5.4"}, {"adapter": "codex", "model": "gpt-5.4"}],
            },
            {"adapter": "claude", "allowed": [{"adapter": "codex", "model": f"m-{i}"} for i in range(33)]},
            {"adapter": "claude", "adapters": []},
            {"adapter": "claude", "adapters": {"other": {}}},
            {"adapter": "claude", "adapters": {"codex": {"base_url": "https://llm.example.invalid/v1"}}},
            {"adapter": "claude", "adapters": {"codex": {"auth": "none"}}},
            {"adapter": "claude", "adapters": {"codex": {"extra": "x"}}},
            {
                "adapter": "claude",
                "base_url": "https://a.example.invalid",
                "auth": "none",
                "adapters": {"claude": {"base_url": "https://b.example.invalid", "auth": "none"}},
            },
        ]:
            with self.subTest(bad=bad), self.assertRaises(Rejected):
                parse_settings(json.dumps({"reviewer": bad}).encode())


class PreferenceTests(unittest.TestCase):
    def config(self, settings):
        return load_config(
            _FakeStore({"allowed_signers": SIGNERS, "settings.json": json.dumps({"reviewer": settings}).encode()})
        )

    def test_precedence_and_authorization(self):
        shared = ("claude/claude-sonnet-5-6:medium", "codex/gpt-6.3-astra:medium")
        self.assertEqual(self.config({}).preferences(None), shared)
        self.assertEqual(
            self.config({"allowed": [{"adapter": "codex", "model": "gpt-6.3-astra"}]}).preferences(None), shared[1:]
        )
        cfg = self.config({"defaults": list(reversed(shared))})
        self.assertEqual(cfg.preferences(None), tuple(reversed(shared)))
        self.assertEqual(cfg.preferences(list(shared)), shared)
        self.assertEqual(cfg.preferences({"adapter": "codex", "model": "gpt-6.3-astra"}), ())
        with self.assertRaises(Rejected):
            cfg.preferences([shared[0], "codex/unapproved:high"])
        with self.assertRaises(Rejected):
            self.config({"allowed": []}).preferences(None)
        self.assertEqual(self.config({"adapter": "claude"}).preferences(None), ())

    def test_keyless_codex_defaults_drop_unreachable_vendor_credentials(self):
        settings = {
            "reviewer": {
                "defaults": ["codex/astra:medium"],
                "adapters": {"codex": {"base_url": "https://example.invalid/v1", "auth": "none"}},
            }
        }
        config = load_config(
            _FakeStore(
                {
                    "allowed_signers": SIGNERS,
                    "settings.json": json.dumps(settings).encode(),
                    "reviewer.sops.json": b"encrypted",
                }
            )
        )
        self.assertNotIn("reviewer.sops.json", config.files)

    def test_allowlist_without_shared_models_requires_an_explicit_selection(self):
        choice = {"adapter": "codex", "model": "gpt-5.4"}
        cfg = self.config({"allowed": [choice]})
        with self.assertRaisesRegex(Rejected, "no authorized shared reviewer"):
            cfg.preferences(None)
        self.assertEqual(cfg.preferences(["codex/gpt-5.4:medium"]), ("codex/gpt-5.4:medium",))

    def test_invalid_lists(self):
        for entries in [[], None, "claude/a:low", ["other/a:low"], ["claude/a"], ["codex/a:typo"], ["codex/a:low"] * 2]:
            with self.subTest(entries=entries), self.assertRaises(Rejected):
                self.config({"defaults": entries})
        with self.assertRaises(Rejected):
            self.config({"defaults": ["claude/a:medium"], "adapter": "claude"})


class GitHubProviderSettingsTests(unittest.TestCase):
    def test_optional_permissions_default_empty_and_propagate(self):
        for raw in [None, b"{}", b'{"github_provider": {}}', b'{"github_provider": {"permissions": []}}']:
            with self.subTest(raw=raw):
                self.assertEqual(parse_settings(raw).github_provider_permissions, ())
        settings = json.dumps({"github_provider": {"permissions": ["pages", "actions"]}}).encode()
        self.assertEqual(parse_settings(settings).github_provider_permissions, ("pages", "actions"))
        # The broker grants the opt-in; the workflow only checks that tenant settings stay well formed.
        load_config(_FakeStore({"allowed_signers": SIGNERS, "settings.json": settings}))

    def test_invalid_github_provider_settings_rejected(self):
        for block in [
            None,
            [],
            "pages",
            {"extra": True},
            {"permissions": "pages"},
            {"permissions": None},
            {"permissions": ["secrets"]},
            {"permissions": ["contents"]},
            {"permissions": ["pages:write"]},
            {"permissions": ["actions:write"]},
            {"permissions": ["pages", "pages"]},
            {"permissions": [123]},
            {"permissions": [True]},
            {"permissions": [None]},
            {"permissions": [{"pages": "write"}]},
            {"permissions": [["pages"]]},
        ]:
            with self.subTest(block=block), self.assertRaises(Rejected):
                parse_settings(json.dumps({"github_provider": block}).encode())


class RequestIpSettingsTests(unittest.TestCase):
    def test_the_addresses_are_optional_and_held_to_the_shared_rule(self):
        # The contract suite compares the rule itself with the broker's.
        parse_settings(json.dumps({"request_ip": ["93.184.216.34/32"]}).encode())
        for value in (None, [], "93.184.216.34/32", ["93.184.216.34"], ["0.0.0.0/0"], ["93.184.216.34/32"] * 2):
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "invalid request_ip"):
                parse_settings(json.dumps({"request_ip": value}).encode())


class IssuedLoginSettingsTests(unittest.TestCase):
    def test_a_tenant_opts_in_by_phase_to_providers_an_issuer_serves(self):
        # The contract suite compares the rule itself with the broker's.
        provider = "cloudflare/cloudflare"
        parsed = parse_settings(json.dumps({"issued_logins": {"preview": [provider], "apply": []}}).encode())
        self.assertEqual(parsed.issued_logins, {"preview": (provider,), "apply": ()})
        self.assertEqual(parse_settings(None).issued_logins, {})
        for value in (None, [provider], {"plan": [provider]}, {"apply": provider}, {"apply": ["example/dns"]}):
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "invalid issued_logins"):
                parse_settings(json.dumps({"issued_logins": value}).encode())
        # The last of two would leave the shared login in use where the broker refuses the file.
        for raw in (
            '{"issued_logins": {"apply": ["%s"]}, "issued_logins": {}}',
            '{"a": {"apply": ["%s"], "apply": []}}',
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(Rejected, "without repeated names"):
                parse_settings((raw % provider).encode())
