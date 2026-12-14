import json
import unittest

from shared.config import TailscaleConfig, parse_settings
from shared.contracts import Rejected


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
