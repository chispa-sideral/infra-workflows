"""Another repository's token: its signed grants, and which verified job they admit to what."""

from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from infra_broker import grants, service
from infra_broker.auth import GITHUB_ACTIONS, Principal
from infra_broker.transport import Denied

KMS_KEY = "projects/example/locations/global/keyRings/ring/cryptoKeys/tenant"
WORKFLOW = "product/infra-workflows/.github/workflows/infra.yml@refs/tags/v2"
CALLER_WORKFLOW = "tenant/project/.github/workflows/release.yml@refs/heads/main"
COMMIT = "c" * 40
READ = {"contents": "read"}


def app(client_id, version=1):
    return {"client_id": client_id, "kms_key_version": f"{KMS_KEY}/cryptoKeyVersions/{version}"}


def tenant(state_repository, state_app, provider_app=None):
    entry = {"state_repository": state_repository, "kms_key": KMS_KEY, "state_app": app(state_app)}
    return entry | ({"provider_app": app(provider_app, 2)} if provider_app else {})


def configuration():
    """A caller's organization (456) and a target organization (777) with a second trust domain."""
    return {
        "audience": "broker",
        "workflow_ref": WORKFLOW,
        "lease_bucket": "lease-bucket",
        "tenants": {
            "456": tenant("tenant/infra-state", "IvCallerState", "IvCallerProvider"),
            "777": tenant("other/infra-state", "IvOtherState", "IvOtherProvider"),
            "777/790": tenant("other/second-state", "IvSecondState", "IvSecondProvider"),
            "777/791": tenant("other/second-state", "IvSecondState"),
        },
    }


def job(**changes):
    claims = {
        "repository_owner_id": "456",
        "repository_id": "123",
        "repository": "tenant/project",
        "ref": "refs/heads/main",
        "event_name": "push",
        "workflow_ref": CALLER_WORKFLOW,
        "job_workflow_ref": CALLER_WORKFLOW,
        "runner_environment": "github-hosted",
    }
    return {name: value for name, value in (claims | changes).items() if value is not None}


def grant(**changes):
    return {
        "caller_owner_id": "456",
        "caller_repository_id": "123",
        "refs": ["refs/heads/main"],
        "events": ["push", "workflow_dispatch"],
        "workflows": [CALLER_WORKFLOW],
        "runner_environment": "github-hosted",
        "permissions": {"contents": "read"},
    } | changes


def scope(declared=None, **changes):
    """A scope document for `other/shared`; `declared` are its grants."""
    header = {
        "schema_version": 3,
        "repository": "other/shared",
        "repository_id": "789",
        "owner_id": "777",
        "ref": "refs/heads/main",
        "environment": "default",
        "infrastructure_path": "infra",
    } | ({} if declared is None else {"grants": declared})
    header = {name: value for name, value in (header | changes).items() if value is not None}
    return ("---\n" + yaml.safe_dump(header) + "---\nShared configuration that named release jobs may read.\n").encode()


IDENTITY = {"repository": "other/shared", "repository_id": "789", "owner_id": "777"}


class Signer:
    """One SSH signing key and the `allowed_signers` line that admits it."""

    def __init__(self, area, name, namespace=grants.NAMESPACE):
        self.key = Path(area) / name
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
        public = self.key.with_suffix(".pub").read_bytes()
        self.line = name.encode() + b' namespaces="' + namespace.encode() + b'" ' + public

    def sign(self, raw, namespace=grants.NAMESPACE):
        command = ["ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n", namespace]
        return subprocess.run(command, input=raw, capture_output=True, check=True).stdout


class SignedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.area = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.owner, cls.stranger = Signer(cls.area, "owner"), Signer(cls.area, "stranger")


class GrantTests(SignedTests):
    def refused(self, reason, call, *arguments):
        with self.assertRaises(Denied) as denied:
            call(*arguments)
        self.assertEqual((denied.exception.status, denied.exception.category), (403, reason))

    def test_only_an_admitted_signer_of_the_exact_bytes_in_the_scope_namespace_verifies(self):
        raw = scope([grant()])
        signers = grants.signers(self.owner.line)
        header = grants.scope((raw, self.owner.sign(raw)), signers, IDENTITY | {"ref": "refs/heads/main"})
        self.assertEqual(header["grants"], [grant()])
        for name, document, signature in [
            ("unlisted signer", raw, self.stranger.sign(raw)),
            ("altered document", raw + b"More.\n", self.owner.sign(raw)),
            ("another namespace", raw, self.owner.sign(raw, "file")),
            ("no signature", raw, b""),
            ("not a signature", raw, b"-----BEGIN SSH SIGNATURE-----\n"),
            ("oversized signature", raw, b"A" * 16385),
        ]:
            with self.subTest(name):
                self.refused("signature", grants.scope, (document, signature), signers, IDENTITY)
        # An unsigned document is refused before anything parses it.
        with patch.object(grants, "document") as document:
            self.refused("signature", grants.scope, (raw, self.stranger.sign(raw)), signers, IDENTITY)
        document.assert_not_called()

    def test_signer_admission_must_be_plain_keys_limited_to_the_scope_namespace(self):
        key = self.owner.line.split(b" ", 2)[2]
        self.assertEqual(
            grants.signers(b"# tenant signers\n" + self.owner.line), b"# tenant signers\n" + self.owner.line
        )
        for name, data in {
            "missing": None,
            "empty": b"",
            "comments only": b"# nobody\n",
            "no namespace": b"owner " + key,
            "another namespace": Signer(self.area, "other", "file").line,
            "certificate authority": b'owner cert-authority,namespaces="infra-workflows-scope" ' + key,
            "oversized": self.owner.line + b"#" * 65536,
        }.items():
            with self.subTest(name):
                self.refused("signers", grants.signers, data)

    def test_a_document_belongs_to_the_repository_and_branch_it_was_read_for(self):
        raw = scope([grant()])
        # Discovery binds the repository only; the authoritative read also binds the branch.
        self.assertEqual(grants.document(raw, IDENTITY)["ref"], "refs/heads/main")
        for name, expected in {
            "another repository name": IDENTITY | {"repository": "other/renamed"},
            "another repository": IDENTITY | {"repository_id": "790"},
            "another owner": IDENTITY | {"owner_id": "456"},
            "another branch": IDENTITY | {"ref": "refs/heads/production"},
            "no identity": {"ref": "refs/heads/main"},
        }.items():
            with self.subTest(name):
                self.refused("context", grants.document, raw, expected)
        self.assertNotIn("grants", grants.document(scope(), IDENTITY))

    def test_grants_are_exact_and_release_only_listed_permissions_at_their_levels(self):
        for name, declared in {
            "not a list": grant(),
            "empty": [],
            "too many": [grant()] * 33,
            "unknown field": [grant(environment="production")],
            "missing field": [{name: value for name, value in grant().items() if name != "events"}],
            "numeric caller": [grant(caller_repository_id=123)],
            "ref pattern": [grant(refs=["refs/heads/*"])],
            "short ref": [grant(refs=["main"])],
            "ref with a dot segment": [grant(refs=["refs/heads/../main"])],
            "no refs": [grant(refs=[])],
            "repeated ref": [grant(refs=["refs/heads/main"] * 2)],
            "one ref, not a list": [grant(refs="refs/heads/main")],
            "event pattern": [grant(events=["push*"])],
            "workflow without a ref": [grant(workflows=["tenant/project/.github/workflows/release.yml"])],
            "workflow path": [grant(workflows=["tenant/project/release.yml@refs/heads/main"])],
            "workflow at a commit": [grant(workflows=[CALLER_WORKFLOW.split("@")[0] + "@" + COMMIT])],
            "several runner environments": [grant(runner_environment=["github-hosted"])],
            "unknown runner environment": [grant(runner_environment="any")],
            "no permissions": [grant(permissions={})],
            "administration": [grant(permissions={"administration": "read"})],
            "secrets": [grant(permissions={"contents": "read", "secrets": "read"})],
            "workflows at read": [grant(permissions={"contents": "write", "workflows": "read"})],
            "organization permission": [grant(permissions={"organization_secrets": "read"})],
            "environments": [grant(permissions={"environments": "read"})],
            "admin level": [grant(permissions={"contents": "admin"})],
            "level list": [grant(permissions={"contents": ["read"]})],
        }.items():
            with self.subTest(name):
                self.refused("invalid_grants", grants.document, scope(declared), IDENTITY)
        accepted = [
            grant(refs=["refs/tags/v1", "refs/pull/7/merge"], workflows=[CALLER_WORKFLOW, CALLER_WORKFLOW + "2"]),
            grant(runner_environment="self-hosted", permissions={"contents": "write", "packages": "read"}),
            grant(permissions={"contents": "write", "workflows": "write"}),
        ]
        self.assertEqual(grants.document(scope(accepted), IDENTITY)["grants"], accepted)

    def test_one_grant_must_admit_every_claim_and_cover_every_requested_permission(self):
        declared = grant(permissions={"contents": "write", "packages": "read"})
        self.assertTrue(grants.covers(declared, job(), READ))
        self.assertTrue(grants.covers(declared, job(), {"contents": "write", "packages": "read"}))
        self.assertFalse(grants.covers(declared, job(), {"packages": "write"}))
        self.assertFalse(grants.covers(grant(), job(), {"contents": "read", "packages": "read"}))
        for name, claims in {
            "another owner": {"repository_owner_id": "457"},
            "another repository": {"repository_id": "124"},
            "another ref": {"ref": "refs/heads/feature"},
            "a ref that only starts alike": {"ref": "refs/heads/main2"},
            "another event": {"event_name": "pull_request"},
            "another workflow": {"workflow_ref": CALLER_WORKFLOW.replace("release", "other")},
            "the workflow at another ref": {"workflow_ref": CALLER_WORKFLOW.replace("main", "feature")},
            "another runner environment": {"runner_environment": "self-hosted"},
        }.items():
            with self.subTest(name):
                self.assertFalse(grants.covers(declared, job(**claims), READ))


class Hub:
    """GitHub as the broker's cloud layer reports it: installations, repositories, branches and signers."""

    def __init__(self):
        self.calls = []
        # Repository by lower-case name: its IDs, the Apps installed on it and its default branch.
        self.repositories = {
            "tenant/infra-state": self.entry("900", "456", "IvCallerState"),
            "other/infra-state": self.entry("901", "777", "IvOtherState"),
            "other/second-state": self.entry("902", "777", "IvSecondState"),
            "other/shared": self.entry("789", "777", "IvOtherProvider"),
            "other/second": self.entry("790", "777", "IvOtherProvider", "IvSecondProvider"),
            "other/unserved": self.entry("791", "777", "IvOtherProvider"),
        }
        self.branches, self.signers = {}, {}
        self.failure: Denied | None = None
        # Apps, by client ID, that are installed but were not given the permission asked for.
        self.unpermitted: set[str] = set()
        # Apps, by client ID, whose tokens GitHub fails to mint.
        self.unavailable: set[str] = set()

    @staticmethod
    def entry(identity, owner, *apps):
        return {"id": identity, "owner_id": owner, "apps": set(apps), "default_branch": "main"}

    def reader(self, app, repository, owner_id):
        self.calls.append(("reader", app["client_id"], repository))
        if app["client_id"] in self.unavailable:
            raise Denied(502, "upstream")
        found = self.repositories.get(repository.lower())
        if found is None or app["client_id"] not in found["apps"] or found["owner_id"] != owner_id:
            raise Denied(403, "installation")
        if app["client_id"] in self.unpermitted:
            raise Denied(403, "app_permission")
        return f"reader:{app['client_id']}:{repository.lower()}", found["id"]

    def repository(self, token, repository):
        self.calls.append(("repository", token, repository))
        found = self.repositories[repository.lower()]
        return {name: found[name] for name in ("id", "owner_id", "default_branch")} | {"full_name": repository.lower()}

    def scope_files(self, token, repository, branch):
        self.calls.append(("scope", token, repository, branch))
        if self.failure:
            raise self.failure
        if (repository.lower(), branch) not in self.branches:
            raise Denied(403, "scope")
        return self.branches[(repository.lower(), branch)]

    def config_files(self, token, repository, names, refusal):
        self.calls.append(("config", token, repository, names, refusal))
        return COMMIT, {name: self.signers[repository] for name in names if repository in self.signers}

    def installation_token(self, app, repository, permissions, *, repository_id=None, owner_id=None):
        self.calls.append(("mint", app["client_id"], repository, permissions, repository_id, owner_id))
        return "ghs_minted"

    def kinds(self):
        return [call[0] for call in self.calls]


class GithubTokenTests(SignedTests):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.second, cls.caller = Signer(cls.area, "second"), Signer(cls.area, "caller")

    def setUp(self):
        self.hub = Hub()
        self.hub.signers = {
            "tenant/infra-state": self.caller.line,
            "other/infra-state": self.owner.line,
            "other/second-state": self.second.line,
        }
        self.commit(scope([grant()]))
        self.broker = service.Broker(configuration(), self.hub)
        self.claims, self.issuer, self.context = job(), GITHUB_ACTIONS, {}
        patcher = patch.object(
            service, "verify", side_effect=lambda token, issuers: Principal(self.issuer, "subject", self.claims)
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def commit(self, raw, repository="other/shared", branch="main", signer=None):
        self.hub.branches[(repository, branch)] = (raw, (signer or self.owner).sign(raw))

    def request(self, repository="other/shared", permissions=None, **claims):
        self.claims, self.context = job(**claims), {}
        self.hub.calls.clear()
        body = {"repository": repository, "permissions": READ if permissions is None else permissions}
        return self.broker.github_token("token", body, self.context)

    def refused(self, category, **arguments):
        with self.assertRaises(Denied) as denied:
            self.request(**arguments)
        self.assertEqual((denied.exception.status, denied.exception.category), (403, category))
        self.assertNotIn("mint", self.hub.kinds())

    def test_a_granted_job_receives_exactly_what_it_asked_of_the_target_organizations_app(self):
        self.assertEqual(self.request("Other/Shared"), {"token": "ghs_minted"})
        self.assertEqual(self.hub.calls[-1], ("mint", "IvOtherProvider", "other/shared", READ, "789", "777"))
        self.assertEqual(
            self.context,
            {
                "owner_id": "456",
                "repository_id": "123",
                "permissions": "contents:read",
                "target_owner_id": "777",
                "target_repository_id": "789",
            },
        )
        # Everything is read with the target organization's Apps and signers; the caller's are never used.
        self.assertEqual(
            {call[1] for call in self.hub.calls if call[0] == "reader"},
            {"IvOtherProvider", "IvOtherState", "IvSecondState"},
        )
        self.assertIn(
            ("config", "reader:IvOtherState:other/infra-state", "other/infra-state", ("allowed_signers",), "signers"),
            self.hub.calls,
        )
        self.assertIn(("scope", "reader:IvOtherProvider:other/shared", "Other/Shared", "main"), self.hub.calls)

    def test_a_request_is_narrowed_to_what_the_grant_releases(self):
        self.commit(scope([grant(permissions={"contents": "write", "packages": "read"})]))
        self.request(permissions={"packages": "read"})
        self.assertEqual(self.hub.calls[-1][3], {"packages": "read"})
        self.request(permissions={"contents": "write", "packages": "read"})
        self.assertEqual(self.hub.calls[-1][3], {"contents": "write", "packages": "read"})
        self.refused("not_granted", permissions={"packages": "write"})
        # Two grants are not added together.
        self.commit(scope([grant(), grant(permissions={"packages": "read"})]))
        self.refused("not_granted", permissions={"contents": "read", "packages": "read"})

    def test_workflows_write_is_released_only_by_a_grant_that_names_it(self):
        both = {"contents": "write", "workflows": "write"}
        self.commit(scope([grant(permissions={"contents": "write", "packages": "write"})]))
        self.refused("not_granted", permissions=both)
        self.refused("not_granted", permissions={"workflows": "write"})
        self.commit(scope([grant(permissions=both)]))
        self.request(permissions=both)
        self.assertEqual(self.hub.calls[-1][3], both)
        self.request(permissions={"contents": "write"})
        self.assertEqual(self.hub.calls[-1][3], {"contents": "write"})

    def test_the_body_names_one_repository_and_grantable_permissions_only(self):
        for body in [
            {},
            {"repository": "other/shared"},
            {"repository": "other/shared", "permissions": {}},
            {"repository": "other/shared", "permissions": READ, "ref": "refs/heads/main"},
            {"repository": "other/shared", "permissions": READ, "repository_id": "789"},
            {"repository": "other", "permissions": READ},
            {"repository": "other/shared/infra", "permissions": READ},
            {"repository": ["other/shared"], "permissions": READ},
            {"repository": "other/shared", "permissions": ["contents"]},
            {"repository": "other/shared", "permissions": {"contents": "admin"}},
            {"repository": "other/shared", "permissions": {"administration": "read"}},
            {"repository": "other/shared", "permissions": {"contents": "read", "secrets": "read"}},
            {"repository": "other/shared", "permissions": {"workflows": "read"}},
            {"repository": "other/shared", "permissions": {"contents": "write", "workflows": "read"}},
            {"repository": "other/shared", "permissions": {"organization_administration": "read"}},
        ]:
            with self.subTest(body=body), self.assertRaises(Denied) as denied:
                self.broker.github_token("token", body, {})
            self.assertEqual((denied.exception.status, denied.exception.category), (400, "body"))
        self.assertEqual(self.hub.calls, [])

    def test_the_caller_must_be_a_tenants_own_job_outside_the_managed_workflow(self):
        for category, claims in [
            ("tenant", {"repository_owner_id": "999"}),
            ("claims", {"ref": None}),
            ("claims", {"workflow_ref": None}),
            ("claims", {"event_name": None}),
            ("claims", {"runner_environment": None}),
            ("claims", {"ref": ["refs/heads/main"]}),
            ("workflow", {"job_workflow_ref": WORKFLOW}),
            ("workflow", {"job_workflow_ref": WORKFLOW.upper()}),
            ("workflow", {"job_workflow_ref": WORKFLOW.replace("v2", "v2-rc")}),
        ]:
            with self.subTest(category=category, claims=claims):
                self.refused(category, **claims)
                self.assertEqual(self.hub.calls, [])
        self.issuer = "https://issuer.example"
        self.refused("issuer")

    def test_no_grant_releases_a_write_to_a_run_a_pull_request_controls(self):
        merge = "refs/pull/7/merge"
        workflow = CALLER_WORKFLOW.replace("refs/heads/main", merge)
        everything = grant(
            refs=["refs/heads/main", merge],
            events=["push", "pull_request", "pull_request_target"],
            workflows=[CALLER_WORKFLOW, workflow],
            permissions={"contents": "write", "workflows": "write"},
        )
        self.commit(scope([everything]))
        for claims in [
            {"event_name": "pull_request", "ref": merge, "workflow_ref": workflow},
            {"event_name": "pull_request_target"},
            {"event_name": "push", "ref": merge, "workflow_ref": workflow},
        ]:
            with self.subTest(claims=claims):
                for permissions in [
                    {"contents": "write"},
                    {"workflows": "write"},
                    {"contents": "read", "workflows": "write"},
                ]:
                    self.refused("pull_request", permissions=permissions, **claims)
                self.assertEqual(self.hub.calls, [])
                # A read the target granted to that run is still released.
                self.assertEqual(self.request(**claims), {"token": "ghs_minted"})
        self.assertEqual(self.request(permissions={"contents": "write"}), {"token": "ghs_minted"})

    def test_a_state_repository_is_never_a_target_by_name_or_by_id(self):
        for repository in ("other/infra-state", "Other/Second-State"):
            with self.subTest(repository=repository):
                self.refused("state_repository", repository=repository)
                self.assertEqual(self.hub.calls, [])
        # A state repository reached under a name the configuration does not hold is still its ID.
        for state in ("other/infra-state", "other/second-state"):
            renamed = self.hub.repositories[state] | {"apps": {"IvOtherProvider"}}
            self.hub.repositories["other/renamed"] = renamed
            self.commit(scope([grant()], repository="other/renamed", repository_id=renamed["id"]), "other/renamed")
            with self.subTest(state=state):
                self.refused("state_repository", repository="other/renamed")

    def test_the_target_is_resolved_by_github_to_one_tenant_of_its_owner(self):
        self.refused("target", repository="unknown/shared")
        self.assertEqual(self.hub.calls, [])
        self.refused("installation", repository="other/absent")
        # A caller's own organization is a target like any other, read with that organization's signers.
        self.hub.repositories["tenant/library"] = Hub.entry("124", "456", "IvCallerProvider")
        self.commit(
            scope([grant()], repository="tenant/library", repository_id="124", owner_id="456"), "tenant/library"
        )
        self.refused("signature", repository="tenant/library")
        self.commit(
            scope([grant()], repository="tenant/library", repository_id="124", owner_id="456"),
            "tenant/library",
            signer=self.caller,
        )
        self.request("tenant/library")
        self.assertEqual(self.hub.calls[-1][1:3], ("IvCallerProvider", "tenant/library"))
        # GitHub's own answer for the repository must agree with the installation's.
        self.hub.repository = lambda token, repository: {
            "id": "789",
            "owner_id": "778",
            "full_name": "other/shared",
            "default_branch": "main",
        }
        self.refused("target")

    def test_a_repository_with_its_own_tenant_entry_uses_that_entrys_app_and_signers(self):
        document = scope([grant()], repository="other/second", repository_id="790")
        self.commit(document, "other/second", signer=self.second)
        self.assertEqual(self.request("other/second"), {"token": "ghs_minted"})
        self.assertEqual(self.hub.calls[-1][:3], ("mint", "IvSecondProvider", "other/second"))
        # The owner's default App found the ID; the entry's own App then reads the scope.
        self.assertIn(("scope", "reader:IvSecondProvider:other/second", "other/second", "main"), self.hub.calls)
        self.assertIn(
            (
                "config",
                "reader:IvSecondState:other/second-state",
                "other/second-state",
                ("allowed_signers",),
                "signers",
            ),
            self.hub.calls,
        )
        # The owner's default signer does not sign for the second trust domain, nor the reverse.
        self.commit(document, "other/second")
        self.refused("signature", repository="other/second")
        self.commit(scope([grant()]), signer=self.second)
        self.refused("signature")
        # The entry's own App must be installed there, and an entry without one grants nothing.
        self.hub.repositories["other/second"]["apps"] = {"IvOtherProvider"}
        self.refused("installation", repository="other/second")
        self.commit(
            scope([grant()], repository="other/unserved", repository_id="791"), "other/unserved", signer=self.second
        )
        self.refused("provider", repository="other/unserved")

    def test_a_refusal_says_which_app_or_permission_is_missing(self):
        self.hub.unpermitted = {"IvOtherProvider"}
        self.refused("app_permission")
        # An App without the permission does not end the search: the owner's next App may read the target.
        document = scope([grant()], repository="other/second", repository_id="790")
        self.commit(document, "other/second", signer=self.second)
        self.assertEqual(self.request("other/second"), {"token": "ghs_minted"})
        self.hub.unpermitted = {"IvSecondProvider"}
        self.refused("app_permission", repository="other/second")
        for unpermitted, apps in [({"IvOtherState"}, {"IvOtherState"}), (set(), set())]:
            self.hub.unpermitted = unpermitted
            self.hub.repositories["other/infra-state"]["apps"] = apps
            with self.subTest(apps=apps):
                self.refused("state_app")
        # Without a Provider App in any of the owner's entries there is nothing to install.
        tenants = configuration()["tenants"] | {"777": tenant("other/infra-state", "IvOtherState")}
        del tenants["777/790"]
        self.broker = service.Broker(configuration() | {"tenants": tenants}, self.hub)
        self.refused("provider")
        self.assertEqual(self.hub.calls, [])

    def test_entries_that_share_a_state_repository_under_another_spelling_are_one_state_repository(self):
        shared = tenant("Other/Infra-State", "IvOtherState", "IvOtherProvider")
        entries = {"777": tenant("other/infra-state", "IvOtherState", "IvOtherProvider"), "777/790": shared}
        for order in (list(entries), list(reversed(entries))):
            tenants = {"456": configuration()["tenants"]["456"]} | {key: entries[key] for key in order}
            self.broker = service.Broker(configuration() | {"tenants": tenants}, self.hub)
            with self.subTest(order=order):
                self.assertEqual(self.request(), {"token": "ghs_minted"})
                self.assertEqual([call[1] for call in self.hub.calls if call[0] == "reader"].count("IvOtherState"), 1)

    def test_grants_come_from_the_signed_scope_of_the_admitted_branch(self):
        production = {"ref": "refs/heads/production"}
        self.commit(scope([grant()], **production))
        self.commit(scope([grant()], **production), branch="production")
        self.assertEqual(self.request(), {"token": "ghs_minted"})
        self.assertEqual([call[3] for call in self.hub.calls if call[0] == "scope"], ["main", "production"])
        # The default branch's document only names the admitted branch; its own grants release nothing.
        self.commit(scope([grant(caller_repository_id="124")], **production), branch="production")
        self.refused("not_granted")
        self.commit(scope(**production), branch="production")
        self.refused("not_granted")
        for name, reason, change in [
            ("unsigned by an admitted signer", "signature", {"signer": self.caller}),
            ("names the default branch", "context", {"raw": scope([grant()])}),
            ("names a third branch", "context", {"raw": scope([grant()], ref="refs/heads/staging")}),
            ("another repository's document", "context", {"raw": scope([grant()], repository_id="790", **production)}),
        ]:
            with self.subTest(name):
                self.commit(
                    change.get("raw", scope([grant()], **production)), branch="production", signer=change.get("signer")
                )
                self.refused(reason)
        del self.hub.branches[("other/shared", "production")]
        self.refused("scope")
        # Without a verified scope on the default branch there is no admitted branch to read.
        self.commit(scope([grant()], **production), branch="production")
        del self.hub.branches[("other/shared", "main")]
        self.refused("scope")
        self.assertEqual([call[3] for call in self.hub.calls if call[0] == "scope"], ["main"])

    def test_the_scope_must_be_signed_for_this_repository_by_its_own_tenants_signer(self):
        for name, reason, raw, signer in [
            ("the caller's signer", "signature", scope([grant()]), self.caller),
            ("an unlisted signer", "signature", scope([grant()]), self.stranger),
            ("another repository's scope", "context", scope([grant()], repository_id="790"), None),
            ("another owner's scope", "context", scope([grant()], owner_id="456"), None),
            ("a renamed repository's scope", "context", scope([grant()], repository="other/old-name"), None),
            ("a scope the workflow refuses", "scope", scope([grant()], infrastructure_path="."), None),
            ("an invalid grant", "invalid_grants", scope([grant(permissions={"secrets": "read"})]), None),
            ("no grants", "not_granted", scope(), None),
        ]:
            with self.subTest(name):
                self.commit(raw, signer=signer)
                self.refused(reason)
        self.commit(scope([grant()]))
        del self.hub.signers["other/infra-state"]
        self.refused("signers")

    def test_every_claim_must_match_the_grant_exactly(self):
        for name, claims in {
            "another caller repository": {"repository_id": "124"},
            "another ref": {"ref": "refs/heads/feature"},
            "another event": {"event_name": "schedule"},
            "another workflow": {"workflow_ref": CALLER_WORKFLOW.replace("release", "ci")},
            "another runner environment": {"runner_environment": "self-hosted"},
        }.items():
            with self.subTest(name):
                self.refused("not_granted", **claims)
        self.assertEqual(self.request(event_name="workflow_dispatch"), {"token": "ghs_minted"})

    def test_an_upstream_failure_is_not_reported_as_a_refusal(self):
        for unavailable, failure in [
            ({"IvOtherProvider"}, None),
            ({"IvOtherState"}, None),
            (set(), Denied(502, "upstream")),
        ]:
            self.hub.unavailable, self.hub.failure = unavailable, failure
            with self.subTest(unavailable=unavailable), self.assertRaises(Denied) as denied:
                self.request()
            self.assertEqual((denied.exception.status, denied.exception.category), (502, "upstream"))

    def test_the_answer_and_the_log_carry_the_category_and_ids_and_never_a_token(self):
        def call(body):
            payload = json.dumps(body).encode()
            environ = {
                "PATH_INFO": "/v1/github-token",
                "REQUEST_METHOD": "POST",
                "CONTENT_LENGTH": str(len(payload)),
                "wsgi.input": BytesIO(payload),
                "HTTP_X_GITHUB_OIDC_TOKEN": "raw.jwt.value",
            }
            answered = []
            with patch("sys.stderr", new=StringIO()) as log:
                result = service.application(self.broker, environ, lambda status, headers: answered.append(status))
            return answered[0], json.loads(b"".join(result)), log.getvalue()

        status, result, log = call({"repository": "other/shared", "permissions": READ})
        self.assertEqual((status, result), ("200 OK", {"token": "ghs_minted"}))
        self.assertEqual(
            json.loads(log),
            {
                "path": "/v1/github-token",
                "owner_id": "456",
                "repository_id": "123",
                "permissions": "contents:read",
                "target_owner_id": "777",
                "target_repository_id": "789",
                "status": 200,
                "error": "",
            },
        )
        self.assertNotIn("ghs_minted", log)
        self.assertNotIn("raw.jwt.value", log)
        status, result, log = call({"repository": "other/shared", "permissions": {"packages": "read"}})
        self.assertEqual((status, result), ("403 Forbidden", {"error": "not_granted"}))
        self.assertEqual((json.loads(log)["error"], json.loads(log)["target_repository_id"]), ("not_granted", "789"))
