"""The requests the broker sends to Cloud KMS, Cloud Storage and GitHub, and the answers it accepts."""

import base64
import hashlib
import json
import unittest
from unittest.mock import patch

from infra_broker import cloud, transport
from infra_broker.transport import Denied

KEY = "projects/example/locations/global/keyRings/ring/cryptoKeys/tenant"
APP = {"client_id": "Iv23Example", "kms_key_version": KEY + "/cryptoKeyVersions/1"}
COMMIT, ROOT_TREE, CONFIG_TREE = "c" * 40, "d" * 40, "e" * 40


def b64(data):
    return base64.b64encode(data).decode()


def segment(value):
    return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.answers = {}
        self.cloud = cloud.Cloud(clock=lambda: 1_800_000_000)
        patcher = patch.object(cloud, "fetch", side_effect=self.fetch)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fetch(self, method, url, headers=None, body=None, limit=None):
        del limit
        self.requests.append((method, url, headers or {}, body))
        if url == cloud.METADATA_TOKEN:
            self.assertEqual(headers, {"Metadata-Flavor": "Google"})
            return 200, json.dumps({"access_token": "google-access", "expires_in": 3600}).encode()
        status, answer = self.answers[(method, url)]
        return status, answer if isinstance(answer, bytes) else json.dumps(answer).encode()

    def sent(self, method, url):
        return next(request for request in self.requests if request[:2] == (method, url))

    def test_lease_is_one_conditional_zero_byte_object_per_job_execution(self):
        url = cloud.STORAGE + "bucket/leases/456/789"
        self.answers[("PUT", url)] = (200, b"")
        self.cloud.lease("bucket", "456", "789")
        _, _, headers, body = self.sent("PUT", url)
        self.assertEqual(body, b"")
        self.assertEqual(headers["x-goog-if-generation-match"], "0")
        self.assertEqual(headers["Authorization"], "Bearer google-access")
        self.answers[("PUT", url)] = (412, b"")
        with self.assertRaises(Denied) as denied:
            self.cloud.lease("bucket", "456", "789")
        self.assertEqual((denied.exception.status, denied.exception.category), (409, "replayed"))
        for status in (201, 403, 500):
            self.answers[("PUT", url)] = (status, b"")
            with self.subTest(status=status), self.assertRaises(Denied) as denied:
                self.cloud.lease("bucket", "456", "789")
            self.assertEqual(denied.exception.status, 502)
        # The metadata token is reused until it nears expiry.
        self.assertEqual([request[1] for request in self.requests].count(cloud.METADATA_TOKEN), 1)

    def test_unwrap_binds_the_ciphertext_to_its_additional_authenticated_data(self):
        url = f"{cloud.KMS}{KEY}:decrypt"
        self.answers[("POST", url)] = (200, {"plaintext": b64(b"secret")})
        self.assertEqual(self.cloud.unwrap(KEY, "Y2lwaGVy", "456:tenant/infra-state"), b"secret")
        self.assertEqual(
            self.sent("POST", url)[3],
            {"ciphertext": "Y2lwaGVy", "additionalAuthenticatedData": b64(b"456:tenant/infra-state")},
        )
        self.answers[("POST", url)] = (400, b"")
        with self.assertRaises(Denied) as denied:
            self.cloud.unwrap(KEY, "Y2lwaGVy", "456:tenant/other")
        self.assertEqual((denied.exception.status, denied.exception.category), (403, "key"))

    def mint(self, grant, *, installation=None, **arguments):
        sign = f"{cloud.KMS}{APP['kms_key_version']}:asymmetricSign"
        self.answers[("POST", sign)] = (200, {"signature": b64(b"signature")})
        self.answers[("GET", cloud.GITHUB + "repos/tenant/project/installation")] = (
            200,
            installation or {"id": 7, "account": {"id": 456}},
        )
        self.answers[("POST", cloud.GITHUB + "app/installations/7/access_tokens")] = (201, grant)
        return self.cloud.installation_token(APP, "tenant/project", **arguments)

    def test_installation_token_is_signed_in_kms_for_one_repository_and_the_requested_permissions(self):
        permissions = {"secrets": "read", "environments": "read"}
        grant = {
            "token": "ghs_example",
            "permissions": permissions | {"metadata": "read"},
            "repositories": [{"id": 123}],
        }
        token = self.mint(grant, permissions=permissions, repository_id="123", owner_id="456")
        self.assertEqual(token, "ghs_example")
        assertion = self.sent("GET", cloud.GITHUB + "repos/tenant/project/installation")[2]["Authorization"]
        header, claims, signature = assertion.removeprefix("Bearer ").split(".")
        self.assertEqual(segment(header), {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(segment(claims), {"iat": 1_799_999_940, "exp": 1_800_000_540, "iss": "Iv23Example"})
        self.assertEqual(base64.urlsafe_b64decode(signature + "=="), b"signature")
        signed = self.sent("POST", f"{cloud.KMS}{APP['kms_key_version']}:asymmetricSign")[3]
        self.assertEqual(signed, {"digest": {"sha256": b64(hashlib.sha256(f"{header}.{claims}".encode()).digest())}})
        request = self.sent("POST", cloud.GITHUB + "app/installations/7/access_tokens")[3]
        self.assertEqual(request, {"permissions": permissions, "repository_ids": [123]})

    def test_state_repository_token_is_selected_by_name(self):
        grant = {
            "token": "ghs_state",
            "permissions": {"contents": "read", "metadata": "read"},
            "repositories": [{"id": 1, "full_name": "Tenant/Project"}],
        }
        self.assertEqual(self.mint(grant, permissions={"contents": "read"}), "ghs_state")
        request = self.sent("POST", cloud.GITHUB + "app/installations/7/access_tokens")[3]
        self.assertEqual(request, {"permissions": {"contents": "read"}, "repositories": ["project"]})

    def test_installation_token_answers_beyond_the_request_are_refused(self):
        permissions = {"contents": "read"}
        good = {"token": "t", "permissions": permissions, "repositories": [{"id": 123}]}
        for name, grant, installation in [
            ("another owner's installation", good, {"id": 7, "account": {"id": 999}}),
            ("two repositories", good | {"repositories": [{"id": 123}, {"id": 124}]}, None),
            ("another repository", good | {"repositories": [{"id": 124}]}, None),
            ("wider permission", good | {"permissions": {"contents": "write"}}, None),
            ("extra permission", good | {"permissions": permissions | {"secrets": "read"}}, None),
            ("no token", good | {"token": ""}, None),
        ]:
            with self.subTest(name), self.assertRaises(Denied):
                self.mint(
                    grant, installation=installation, permissions=permissions, repository_id="123", owner_id="456"
                )

    def tree(self, config_entries, *, truncated=False):
        base = cloud.GITHUB + "repos/tenant/infra-state/git/"
        self.answers[("GET", base + "ref/heads/main")] = (
            200,
            {"ref": "refs/heads/main", "object": {"type": "commit", "sha": COMMIT}},
        )
        root = [{"path": "config", "mode": "040000", "type": "tree", "sha": CONFIG_TREE}]
        self.answers[("GET", base + "trees/" + COMMIT)] = (200, {"sha": ROOT_TREE, "tree": root, "truncated": False})
        self.answers[("GET", base + "trees/" + CONFIG_TREE)] = (200, {"tree": config_entries, "truncated": truncated})
        for entry in config_entries:
            content = {"encoding": "base64", "content": b64(entry["path"].encode())}
            self.answers[("GET", base + "blobs/" + entry["sha"])] = (200, content)
        return self.cloud.config_files("state-token", "tenant/infra-state")

    def test_config_is_read_from_one_resolved_commit_of_main(self):
        entry = {"mode": "100644", "type": "blob", "size": 10}
        commit, files = self.tree(
            [
                entry | {"path": "keys.json", "sha": "1" * 40},
                entry | {"path": "settings.json", "sha": "2" * 40},
                entry | {"path": "reviewer.sops.json", "sha": "3" * 40},
            ]
        )
        self.assertEqual(commit, COMMIT)
        self.assertEqual(files, {"keys.json": b"keys.json", "settings.json": b"settings.json"})
        paths = [request[1].removeprefix(cloud.GITHUB + "repos/tenant/infra-state/git/") for request in self.requests]
        self.assertEqual(
            paths,
            ["ref/heads/main", "trees/" + COMMIT, "trees/" + CONFIG_TREE, "blobs/" + "1" * 40, "blobs/" + "2" * 40],
        )
        self.assertEqual(self.tree([entry | {"path": "keys.json", "sha": "1" * 40}])[1].keys(), {"keys.json"})

    def test_config_must_be_a_directory_of_the_resolved_commit(self):
        base = cloud.GITHUB + "repos/tenant/infra-state/git/"
        self.tree([{"path": "keys.json", "sha": "1" * 40, "mode": "100644", "type": "blob", "size": 10}])
        for entry in [{"mode": "160000", "type": "commit"}, {"mode": "120000", "type": "blob"}]:
            root = [{"path": "config", "sha": CONFIG_TREE} | entry]
            self.answers[("GET", base + "trees/" + COMMIT)] = (200, {"tree": root, "truncated": False})
            with self.subTest(entry=entry), self.assertRaises(Denied):
                self.cloud.config_files("state-token", "tenant/infra-state")
        # A state repository without `config/` has no registry, so it admits nobody.
        self.answers[("GET", base + "trees/" + COMMIT)] = (200, {"tree": [], "truncated": False})
        self.assertEqual(self.cloud.config_files("state-token", "tenant/infra-state"), (COMMIT, {}))

    def test_config_entries_that_are_not_bounded_ordinary_files_are_refused(self):
        entry = {"path": "keys.json", "sha": "1" * 40, "mode": "100644", "type": "blob", "size": 10}
        for name, changed in {
            "symlink": {"mode": "120000"},
            "directory": {"type": "tree", "mode": "040000"},
            "oversized": {"size": cloud.CONFIG_FILE_LIMIT + 1},
        }.items():
            with self.subTest(name), self.assertRaises(Denied):
                self.tree([entry | changed])
        with self.assertRaises(Denied):
            self.tree([entry], truncated=True)


class TransportTests(unittest.TestCase):
    def sent(self, *arguments):
        with patch.object(transport.urllib.request, "build_opener") as build:
            response = build.return_value.open.return_value.__enter__.return_value
            response.status, response.read.return_value = 200, b"{}"
            self.assertEqual(transport.fetch(*arguments), (200, b"{}"))
        build.assert_called_once_with(transport.NoRedirect)
        return build.return_value.open.call_args.args[0]

    def test_json_bodies_are_declared_as_json_and_the_empty_lease_body_is_not(self):
        request = self.sent(
            "POST", "https://kms.example.invalid/v1/key:decrypt", {"Authorization": "Bearer t"}, {"a": 1}
        )
        self.assertEqual((request.get_method(), request.data), ("POST", b'{"a": 1}'))
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(request.get_header("Authorization"), "Bearer t")
        lease = self.sent(
            "PUT", "https://storage.example.invalid/bucket/leases/1/2", {"x-goog-if-generation-match": "0"}, b""
        )
        self.assertEqual((lease.get_method(), lease.data, lease.has_header("Content-type")), ("PUT", b"", False))
        self.assertFalse(self.sent("GET", "https://api.example.invalid/x").has_header("Content-type"))

    def test_an_oversized_or_unreachable_answer_is_an_upstream_failure(self):
        with patch.object(transport.urllib.request, "build_opener") as build:
            response = build.return_value.open.return_value.__enter__.return_value
            response.status, response.read.return_value = 200, b"x" * 11
            with self.assertRaises(Denied) as denied:
                transport.fetch("GET", "https://api.example.invalid/x", limit=10)
            self.assertEqual(denied.exception.status, 502)
            build.return_value.open.side_effect = OSError("unreachable")
            with self.assertRaises(Denied):
                transport.fetch("GET", "https://api.example.invalid/x")
