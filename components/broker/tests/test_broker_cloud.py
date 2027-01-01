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


def blob_id(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()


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

    def test_a_lease_can_hold_what_a_later_request_of_the_job_reads(self):
        url = cloud.STORAGE + "bucket/leases/456/789-tenants"
        self.answers[("PUT", url)] = (200, b"")
        self.cloud.lease("bucket", "456", "789-tenants", b'{"777": ["stub"]}')
        _, _, headers, body = self.sent("PUT", url)
        self.assertEqual((body, headers["Content-Length"]), (b'{"777": ["stub"]}', "17"))
        self.assertEqual(headers["x-goog-if-generation-match"], "0")
        self.answers[("GET", url)] = (200, body)
        self.assertEqual(self.cloud.leased("bucket", "456", "789-tenants"), {"777": ["stub"]})
        self.answers[("GET", url)] = (404, b"")
        self.assertIsNone(self.cloud.leased("bucket", "456", "789-tenants"))
        # Only a missing object means that nothing was recorded.
        for answer in ((403, b""), (500, b""), (200, b""), (200, b"[]")):
            self.answers[("GET", url)] = answer
            with self.subTest(answer=answer), self.assertRaises(Denied) as denied:
                self.cloud.leased("bucket", "456", "789-tenants")
            self.assertEqual(denied.exception.status, 502)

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

    def test_a_missing_permission_is_told_apart_from_a_missing_installation(self):
        installation = ("GET", cloud.GITHUB + "repos/tenant/project/installation")
        mint = ("POST", cloud.GITHUB + "app/installations/7/access_tokens")
        self.mint({"token": "t", "permissions": {}, "repositories": [{"id": 123}]}, permissions={}, repository_id="123")
        for name, call, status, refusal in [
            ("permission not granted to the installation", mint, 422, (403, "app_permission")),
            ("suspended installation", mint, 403, (403, "installation")),
            ("installation just removed", mint, 404, (403, "installation")),
            ("GitHub failure", mint, 500, (502, "upstream")),
            ("not installed", installation, 404, (403, "installation")),
        ]:
            self.answers[call] = (status, {"message": "text of GitHub's answer"})
            with self.subTest(name), self.assertRaises(Denied) as denied:
                self.cloud.installation_token(APP, "tenant/project", {"contents": "read"}, repository_id="123")
            self.assertEqual((denied.exception.status, denied.exception.category), refusal)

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

    def test_a_named_config_file_is_read_from_the_same_resolved_commit(self):
        entry = {"mode": "100644", "type": "blob", "size": 10}
        entries = [entry | {"path": "allowed_signers", "sha": "4" * 40}, entry | {"path": "keys.json", "sha": "1" * 40}]
        self.tree(entries)
        commit, files = self.cloud.config_files("state-token", "tenant/infra-state", ("allowed_signers",))
        self.assertEqual((commit, files), (COMMIT, {"allowed_signers": b"allowed_signers"}))
        # A caller that reports repository facts as refusals names the refusal; an API failure stays upstream.
        signers = entry | {"path": "allowed_signers", "sha": "4" * 40}
        for changed in ({"mode": "120000"}, {"type": "tree", "mode": "040000"}, {"size": cloud.CONFIG_FILE_LIMIT + 1}):
            self.tree([signers | changed])
            for refusal, expected in (("signers", (403, "signers")), (None, (502, "upstream"))):
                with self.subTest(changed=changed, refusal=refusal), self.assertRaises(Denied) as denied:
                    self.cloud.config_files("state-token", "tenant/infra-state", ("allowed_signers",), refusal)
                self.assertEqual((denied.exception.status, denied.exception.category), expected)
        self.tree([signers])
        blob = ("GET", cloud.GITHUB + "repos/tenant/infra-state/git/blobs/" + "4" * 40)
        self.answers[blob] = (500, b"")
        with self.assertRaises(Denied) as denied:
            self.cloud.config_files("state-token", "tenant/infra-state", ("allowed_signers",), "signers")
        self.assertEqual((denied.exception.status, denied.exception.category), (502, "upstream"))

    def test_a_reader_is_a_read_token_for_one_repository_by_name_with_its_id(self):
        grant = {
            "token": "ghs_reader",
            "permissions": {"contents": "read", "metadata": "read"},
            "repositories": [{"id": 123, "full_name": "Tenant/Project"}],
        }
        sign = f"{cloud.KMS}{APP['kms_key_version']}:asymmetricSign"
        self.answers[("POST", sign)] = (200, {"signature": b64(b"signature")})
        installation = ("GET", cloud.GITHUB + "repos/tenant/project/installation")
        self.answers[installation] = (200, {"id": 7, "account": {"id": 456}})
        mint = ("POST", cloud.GITHUB + "app/installations/7/access_tokens")
        self.answers[mint] = (201, grant)
        self.assertEqual(self.cloud.reader(APP, "tenant/project", "456"), ("ghs_reader", "123"))
        self.assertEqual(self.sent(*mint)[3], {"permissions": {"contents": "read"}, "repositories": ["project"]})
        for name, installed, answer in [
            ("another owner's installation", {"id": 7, "account": {"id": 999}}, grant),
            ("no repository id", None, grant | {"repositories": [{"full_name": "tenant/project"}]}),
            ("text repository id", None, grant | {"repositories": [{"id": "123", "full_name": "tenant/project"}]}),
            ("another repository", None, grant | {"repositories": [{"id": 123, "full_name": "tenant/other"}]}),
        ]:
            self.answers[installation] = (200, installed or {"id": 7, "account": {"id": 456}})
            self.answers[mint] = (201, answer)
            with self.subTest(name), self.assertRaises(Denied):
                self.cloud.reader(APP, "tenant/project", "456")

    def test_repository_facts_are_the_ids_name_and_default_branch_github_reports(self):
        url = cloud.GITHUB + "repos/tenant/project"
        facts = {"id": 123, "full_name": "Tenant/Project", "default_branch": "main", "owner": {"id": 456}}
        self.answers[("GET", url)] = (200, facts)
        self.assertEqual(
            self.cloud.repository("reader", "tenant/project"),
            {"id": "123", "owner_id": "456", "full_name": "Tenant/Project", "default_branch": "main"},
        )
        self.assertEqual(self.sent("GET", url)[2]["Authorization"], "Bearer reader")
        for name, answer in {
            "not found": (404, {}),
            "text id": (200, facts | {"id": "123"}),
            "no owner": (200, {key: value for key, value in facts.items() if key != "owner"}),
            "no default branch": (200, facts | {"default_branch": None}),
        }.items():
            self.answers[("GET", url)] = answer
            with self.subTest(name), self.assertRaises(Denied) as denied:
                self.cloud.repository("reader", "tenant/project")
            self.assertEqual(denied.exception.status, 502)

    def scope(self, branch="main", *, ref=None, root=None, infra=None, blobs=None, truncated=False):
        """Answer a scope read of `tenant/project` and return what the broker reads."""
        base = cloud.GITHUB + "repos/tenant/project/git/"
        files = {"scope.md": b"scope bytes", "scope.md.sig": b"signature bytes"}
        entries = [
            {"path": name, "mode": "100644", "type": "blob", "size": len(raw), "sha": blob_id(raw)}
            for name, raw in files.items()
        ]
        self.answers[("GET", base + "ref/heads/" + branch)] = ref or (
            200,
            {"ref": "refs/heads/" + branch, "object": {"type": "commit", "sha": COMMIT}},
        )
        root = [{"path": "infra", "mode": "040000", "type": "tree", "sha": CONFIG_TREE}] if root is None else root
        self.answers[("GET", base + "trees/" + COMMIT)] = (200, {"tree": root, "truncated": truncated})
        self.answers[("GET", base + "trees/" + CONFIG_TREE)] = (
            200,
            {"tree": entries if infra is None else infra, "truncated": False},
        )
        for name, raw in files.items():
            answer = {"encoding": "base64", "content": base64.encodebytes(raw).decode()}
            self.answers[("GET", base + "blobs/" + blob_id(raw))] = (200, answer | (blobs or {}).get(name, {}))
        self.requests.clear()
        return self.cloud.scope_files("reader", "tenant/project", branch)

    def test_a_scope_and_its_signature_are_read_from_one_resolved_branch_head(self):
        self.assertEqual(self.scope(), (b"scope bytes", b"signature bytes"))
        base = cloud.GITHUB + "repos/tenant/project/git/"
        self.assertEqual(
            [request[1].removeprefix(base) for request in self.requests],
            [
                "ref/heads/main",
                "trees/" + COMMIT,
                "trees/" + CONFIG_TREE,
                "blobs/" + blob_id(b"scope bytes"),
                "blobs/" + blob_id(b"signature bytes"),
            ],
        )
        self.assertEqual(self.scope("release/2.x"), (b"scope bytes", b"signature bytes"))

    def test_a_pull_request_head_is_the_second_parent_of_its_merge_commit(self):
        url = cloud.GITHUB + "repos/tenant/project/git/commits/" + COMMIT
        parents = [{"sha": ROOT_TREE}, {"sha": CONFIG_TREE}]
        self.answers[("GET", url)] = (200, {"sha": COMMIT, "parents": parents})
        self.assertEqual(self.cloud.merged_head("reader", "tenant/project", COMMIT), CONFIG_TREE)
        for answer, refusal in [
            ((404, {}), (403, "scope")),
            ((200, {"parents": parents[:1]}), (403, "scope")),
            ((200, {"parents": [*parents, {"sha": COMMIT}]}), (403, "scope")),
            ((500, {}), (502, "upstream")),
            ((200, {}), (502, "upstream")),
            ((200, {"parents": [parents[0], CONFIG_TREE]}), (502, "upstream")),
            ((200, {"parents": [parents[0], {"sha": "main"}]}), (502, "upstream")),
        ]:
            self.answers[("GET", url)] = answer
            with self.subTest(answer=answer), self.assertRaises(Denied) as denied:
                self.cloud.merged_head("reader", "tenant/project", COMMIT)
            self.assertEqual((denied.exception.status, denied.exception.category), refusal)

    def test_a_branch_or_tree_that_holds_no_ordinary_scope_pair_is_refused_as_the_repositorys_fact(self):
        entry = {"path": "scope.md", "mode": "100644", "type": "blob", "size": 11, "sha": blob_id(b"scope bytes")}
        signature = entry | {"path": "scope.md.sig", "size": 15, "sha": blob_id(b"signature bytes")}
        for name, arguments in {
            "no such branch": {"ref": (404, {})},
            "no infra directory": {"root": []},
            "infra is a file": {"root": [{"path": "infra", "mode": "100644", "type": "blob", "sha": CONFIG_TREE}]},
            "infra is a submodule": {
                "root": [{"path": "infra", "mode": "160000", "type": "commit", "sha": CONFIG_TREE}]
            },
            "truncated root": {"truncated": True},
            "no scope": {"infra": [signature]},
            "no signature": {"infra": [entry]},
            "symlinked scope": {"infra": [entry | {"mode": "120000"}, signature]},
            "oversized scope": {"infra": [entry | {"size": cloud.SCOPE_FILE_LIMIT + 1}, signature]},
            "empty signature": {"infra": [entry, signature | {"size": 0}]},
        }.items():
            with self.subTest(name), self.assertRaises(Denied) as denied:
                self.scope(**arguments)
            self.assertEqual((denied.exception.status, denied.exception.category), (403, "scope"))
        for branch in ("", "../main", "main/../other", "main?ref=x", "-x", "a" * 256):
            with self.subTest(branch=branch), self.assertRaises(Denied) as denied:
                self.cloud.scope_files("reader", "tenant/project", branch)
            self.assertEqual((denied.exception.status, denied.exception.category), (403, "scope"))

    def test_an_answer_that_is_not_the_object_the_tree_names_is_an_upstream_failure(self):
        entry = {"path": "scope.md", "mode": "100644", "type": "blob", "size": 11, "sha": blob_id(b"scope bytes")}
        signature = entry | {"path": "scope.md.sig", "size": 15, "sha": blob_id(b"signature bytes")}
        other = {"ref": "refs/heads/main2", "object": {"type": "commit", "sha": COMMIT}}
        for name, arguments in {
            "another ref answered": {"ref": (200, other)},
            "a tag object answered": {
                "ref": (200, {"ref": "refs/heads/main", "object": {"type": "tag", "sha": COMMIT}})
            },
            "malformed commit id": {
                "ref": (200, {"ref": "refs/heads/main", "object": {"type": "commit", "sha": "main"}})
            },
            "ref lookup failed": {"ref": (500, {})},
            "duplicate entries": {"infra": [entry, entry, signature]},
            "nested path": {"infra": [entry | {"path": "x/scope.md"}, signature]},
            "malformed blob id": {"infra": [entry | {"sha": "scope"}, signature]},
            "size differs": {"infra": [entry | {"size": 12}, signature]},
            "content differs": {"blobs": {"scope.md": {"content": b64(b"other bytes")}}},
            "not base64": {"blobs": {"scope.md": {"content": "scope bytes!"}}},
            "another encoding": {"blobs": {"scope.md.sig": {"encoding": "utf-8"}}},
        }.items():
            with self.subTest(name), self.assertRaises(Denied) as denied:
                self.scope(**arguments)
            self.assertEqual((denied.exception.status, denied.exception.category), (502, "upstream"))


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
