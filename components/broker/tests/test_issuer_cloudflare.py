"""The Cloudflare issuer: its settings, the tokens it creates and the ones it deletes."""

from datetime import UTC, datetime
import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from infra_broker.issuers import cloudflare
from infra_broker.transport import Denied

ACCOUNT = "a" * 32
SETTINGS = {"account_id": ACCOUNT}
MINTER = "minter-token-of-the-tenant"
SECRET = {"account_id": ACCOUNT, "api_token": MINTER}
NOW = 1_800_000_000
# Public example addresses: documentation ranges are not global, so the rules refuse them.
ADDRESSES = ["93.184.216.34/32", "2606:2800:220:1::/64"]
ACCOUNT_SCOPE, ZONE_SCOPE = "com.cloudflare.api.account", "com.cloudflare.api.account.zone"
GROUPS = [
    {"id": "g-settings-read", "name": "Account Settings Read", "scopes": [ACCOUNT_SCOPE]},
    {"id": "g-tunnel-write", "name": "Cloudflare Tunnel Write", "scopes": [ACCOUNT_SCOPE]},
    {"id": "g-access-account", "name": "Access: Apps and Policies Read", "scopes": [ACCOUNT_SCOPE]},
    {"id": "g-access-zone", "name": "Access: Apps and Policies Read", "scopes": [ZONE_SCOPE]},
    {"id": "g-tokens-read", "name": "Account API Tokens Read", "scopes": [ACCOUNT_SCOPE]},
    {"id": "g-tokens-write", "name": "Account API Tokens Write", "scopes": [ACCOUNT_SCOPE]},
    {"id": "g-dns-read", "name": "DNS Read", "scopes": [ZONE_SCOPE]},
    {"id": "g-dns-write", "name": "DNS Write", "scopes": [ZONE_SCOPE]},
    {"id": "g-purge", "name": "Cache Purge", "scopes": [ZONE_SCOPE]},
    {"id": "g-twice-1", "name": "Twice Write", "scopes": [ZONE_SCOPE]},
    {"id": "g-twice-2", "name": "Twice Write", "scopes": [ZONE_SCOPE]},
    {"id": "g-closed", "name": "Closed Read", "scopes": [ZONE_SCOPE], "is_selectable": False},
    {"id": "g-user", "name": "Memberships Read", "scopes": ["com.cloudflare.api.user"]},
    {"id": "g-bucket", "name": "Bucket Item Read", "scopes": ["com.cloudflare.edge.r2.bucket"]},
]
NAMED = {"account": ["Cloudflare Tunnel Write"], "zone": ["DNS Read", "DNS Write"]}


def at(offset):
    return datetime.fromtimestamp(NOW + offset, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Account:
    """The token endpoints of one Cloudflare account."""

    def __init__(self):
        self.tokens, self.calls, self.answer, self.failing = [], [], {}, {}
        self.page_size = 50

    def add(self, name, expires_on, token_id=None):
        self.tokens.append({"id": token_id or f"old-{len(self.tokens)}", "name": name, "expires_on": expires_on})

    def names(self):
        return [token["name"] for token in self.tokens]

    def fetch(self, method, url, headers, body, limit):
        del limit
        assert headers["Authorization"] == "Bearer " + MINTER
        parts = urlsplit(url)
        path = url.split("?")[0].removeprefix(f"{cloudflare.ACCOUNTS}{ACCOUNT}/")
        self.calls.append((method, path, body))
        failure = self.failing.get((method, path)) or self.failing.get(method)
        if failure:
            return failure, b'{"errors": [{"message": "private detail"}]}'
        if method == "DELETE":
            found = [token for token in self.tokens if "tokens/" + token["id"] == path]
            for token in found:
                self.tokens.remove(token)
            return (200, self.result({"id": path})) if found else (404, b"")
        if method == "POST":
            token = {"id": f"new-{len(self.calls)}"} | body
            self.tokens.append(token)
            return 200, self.result(token | {"value": "value-of-" + body["name"].replace(" ", "-")} | self.answer)
        query = {name: values[0] for name, values in parse_qs(parts.query).items()}
        rows = GROUPS if path == "tokens/permission_groups" else self.tokens
        if path == "tokens" and query.get("include_expired") != "true":
            rows = [token for token in rows if token["expires_on"] is None or token["expires_on"] > at(0)]
        start = (int(query["page"]) - 1) * self.page_size
        return 200, self.result(rows[start : start + self.page_size])

    @staticmethod
    def result(value):
        return json.dumps({"success": True, "errors": [], "result": value}).encode()


class CloudflareIssuerTests(unittest.TestCase):
    def setUp(self):
        self.account = Account()
        self.enterContext(patch.object(cloudflare, "fetch", side_effect=self.account.fetch))
        self.enterContext(patch.object(cloudflare.time, "time", return_value=NOW))

    def issue(self, write=True, request_ip=ADDRESSES, settings=SETTINGS, secret=SECRET):
        return cloudflare.issue_login(settings, secret, "9001", write=write, request_ip=request_ip)

    def refused(self, category, call, status=403):
        with self.assertRaises(Denied) as denied:
            call()
        self.assertEqual((denied.exception.status, denied.exception.category), (status, category))

    def posted(self):
        return [body for method, _, body in self.account.calls if method == "POST"]

    def test_a_job_gets_one_short_token_for_the_account_and_all_its_zones_from_the_callers_addresses(self):
        self.assertEqual(self.issue(), {"api_token": "value-of-infra-workflows-job-9001-apply"})
        (apply,) = self.posted()
        account = f"{ACCOUNT_SCOPE}.{ACCOUNT}"
        # Everything Cloudflare lets the minter grant there, except managing tokens: that would outlive the job.
        groups = [
            ["g-settings-read", "g-tunnel-write", "g-access-account", "g-tokens-read"],
            ["g-access-zone", "g-dns-read", "g-dns-write", "g-purge", "g-twice-1", "g-twice-2"],
        ]
        resources = [{account: "*"}, {account: {ZONE_SCOPE + ".*": "*"}}]
        self.assertEqual(
            apply,
            {
                "name": "infra-workflows job 9001 apply",
                "policies": [
                    {"effect": "allow", "resources": where, "permission_groups": [{"id": group} for group in found]}
                    for where, found in zip(resources, groups, strict=True)
                ],
                "expires_on": at(50 * 60),
                "condition": {"request.ip": {"in": ADDRESSES}},
            },
        )

    def granted(self):
        return [[group["id"] for group in policy["permission_groups"]] for policy in self.posted()[-1]["policies"]]

    def test_a_preview_only_reads(self):
        self.issue(write=False, settings=SETTINGS | {"ttl_minutes": 60})
        self.assertEqual(
            self.granted(), [["g-settings-read", "g-access-account", "g-tokens-read"], ["g-access-zone", "g-dns-read"]]
        )
        self.assertEqual(
            [self.posted()[-1][name] for name in ("name", "expires_on")], ["infra-workflows job 9001 preview", at(3600)]
        )

    def test_the_tenant_can_name_the_groups_of_a_phase_instead(self):
        settings = SETTINGS | {"permissions": {"apply": NAMED}}
        self.issue(settings=settings)
        self.assertEqual(self.granted(), [["g-tunnel-write"], ["g-dns-read", "g-dns-write"]])
        # The same name at the other level is another group, and the other phase keeps its default.
        self.issue(settings=SETTINGS | {"permissions": {"apply": {"zone": ["Access: Apps and Policies Read"]}}})
        self.assertEqual(self.granted(), [["g-access-zone"]])
        self.issue(write=False, settings=settings)
        self.assertEqual(len(self.granted()), 2)

    def test_nothing_is_created_without_addresses_or_with_a_name_that_is_not_one_selectable_group(self):
        self.refused("request_ip", lambda: self.issue(request_ip=[]))
        self.assertEqual(self.account.calls, [])
        for name in ("No Such Write", "Twice Write", "Closed Read", "Cloudflare Tunnel Write", "dns write"):
            settings = SETTINGS | {"permissions": {"apply": {"zone": ["DNS Write", name]}}}
            with self.subTest(name=name):
                self.refused("cloudflare_permission", lambda: self.issue(settings=settings))
        with patch.dict(globals(), {"GROUPS": []}):
            self.refused("cloudflare_permission", self.issue)
        self.assertEqual(self.posted(), [])

    def test_the_minter_token_is_used_only_for_the_account_it_was_wrapped_for(self):
        for secret in (
            SECRET | {"account_id": "c" * 32},
            {"api_token": MINTER},
            SECRET | {"api_token": ""},
            SECRET | {"api_token": MINTER + "\r\nX: y"},
            SECRET | {"api_token": None},
            SECRET | {"extra": "x"},
            {},
        ):
            with self.subTest(secret=secret):
                self.refused("key", lambda: self.issue(secret=secret))
                self.refused("key", lambda: cloudflare.revoke(SETTINGS, secret, "9001"))
        self.assertEqual(self.account.calls, [])

    def test_either_spelling_of_the_condition_confirms_the_restriction(self):
        reordered = {"in": ADDRESSES[::-1], "not_in": []}
        for condition in ({"request.ip": reordered}, {"request_ip": reordered}, {"request_ip": {"in": ADDRESSES}}):
            with self.subTest(condition=condition):
                self.account.answer = {"condition": condition}
                self.assertIn("api_token", self.issue())

    def test_a_token_whose_restriction_or_expiry_is_not_confirmed_is_deleted(self):
        listed = {"in": ADDRESSES}
        for answer in [
            {"condition": None},
            {"condition": {}},
            {"condition": {"request.ip": None}},
            {"condition": {"request.ip": {"in": []}}},
            {"condition": {"request.ip": {"in": ADDRESSES[:1]}}},
            {"condition": {"request.ip": {"in": [*ADDRESSES, "0.0.0.0/0"]}}},
            {"condition": {"request.ip": {"in": [7]}}},
            {"condition": {"request.ip": listed | {"not_in": ADDRESSES[:1]}}},
            {"condition": {"request.ip": listed, "request_ip": listed}},
            {"expires_on": None},
            {"expires_on": "later"},
            {"expires_on": at(50 * 60).removesuffix("Z")},
            {"expires_on": at(50 * 60 + 1)},
            {"expires_on": at(0)},
        ]:
            with self.subTest(answer=answer):
                self.account.answer = answer
                self.refused("cloudflare_restriction", self.issue, 502)
                self.assertEqual(self.account.tokens, [])

    def test_a_token_whose_answer_was_lost_is_removed_and_no_other(self):
        self.account.add("infra-workflows job 90010 default", at(600))
        create = self.account.fetch

        def lose(method, *arguments):
            """Creates the token, but its answer never arrives."""
            answer = create(method, *arguments)
            if method == "POST":
                raise Denied(502, "upstream")
            return answer

        with patch.object(cloudflare, "fetch", side_effect=lose):
            self.refused("upstream", self.issue, 502)
        self.assertEqual(self.account.names(), ["infra-workflows job 90010 default"])
        # A cleanup that fails as well hides nothing: the first failure is the answer.
        self.account.answer, self.account.failing = {"value": "short"}, {"DELETE": 500}
        self.refused("cloudflare", self.issue, 502)

    def test_a_revoke_ends_exactly_this_jobs_tokens_on_every_page_and_may_be_repeated(self):
        self.account.page_size = 2
        for name in ("9001 a", "90010 a", "900 a", "9001 b", "9002 a", "9001 c"):
            self.account.add("infra-workflows job " + name, at(600))
        self.account.add("infra-workflows job 9001", at(600))
        for _ in range(2):
            cloudflare.revoke(SETTINGS, SECRET, "9001")
        kept = ["infra-workflows job " + name for name in ("90010 a", "900 a", "9002 a", "9001")]
        self.assertEqual(self.account.names(), kept)

    def test_a_token_already_gone_is_no_failure_and_one_that_stays_does_not_keep_the_others(self):
        for name in "abc":
            self.account.add(f"infra-workflows job 9001 {name}", at(600), token_id=name)
        self.account.failing = {("DELETE", "tokens/a"): 404, ("DELETE", "tokens/b"): 500}
        self.refused("cloudflare", lambda: cloudflare.revoke(SETTINGS, SECRET, "9001"), 502)
        self.assertEqual([token["id"] for token in self.account.tokens], ["a", "b"])
        # An answer that does not confirm the deletion is a failure, whatever its status.
        self.account.failing = {("DELETE", "tokens/a"): 404, ("DELETE", "tokens/b"): 200}
        self.refused("cloudflare", lambda: cloudflare.revoke(SETTINGS, SECRET, "9001"), 502)
        self.account.failing = {("DELETE", "tokens/a"): 404}
        cloudflare.revoke(SETTINGS, SECRET, "9001")

    def test_pruning_takes_only_tokens_that_have_certainly_expired_and_its_mode_covers(self):
        ours = "infra-workflows job 77 default"
        tokens = {
            "ours, expired": (ours, at(-3600)),
            "ours, expired just now": (ours, at(-30)),
            "ours, live": (ours, at(600)),
            "ours, without an expiry": (ours, None),
            "ours, unreadable expiry": (ours, "yesterday"),
            "ours, no time zone": (ours, "2001-01-01T00:00:00"),
            "theirs, expired": ("someone's token", at(-3600)),
            "theirs, a similar name": ("infra-workflows job x", at(-3600)),
            "theirs, without an expiry": ("someone's token", None),
        }
        own, every = {"ours, expired"}, {"ours, expired", "theirs, expired", "theirs, a similar name"}
        for settings, pruned in [
            ({}, own),
            ({"prune_expired": "own"}, own),
            ({"prune_expired": "all"}, every),
            ({"prune_expired": True}, every),
            ({"prune_expired": "none"}, set()),
            ({"prune_expired": False}, set()),
        ]:
            with self.subTest(settings=settings):
                self.account.tokens.clear()
                for index, (name, expires_on) in enumerate(tokens.values()):
                    self.account.add(name, expires_on, token_id=f"t{index}")
                cloudflare.revoke(SETTINGS | settings, SECRET, "9001")
                left = {token["id"] for token in self.account.tokens}
                self.assertEqual({name for n, name in enumerate(tokens) if f"t{n}" not in left}, pruned)

    def test_pruning_is_bounded_and_its_failure_is_not_the_revokes(self):
        for _ in range(cloudflare.PRUNE_LIMIT + 3):
            self.account.add("infra-workflows job 77 default", at(-3600))
        cloudflare.revoke(SETTINGS, SECRET, "9001")
        self.assertEqual(len(self.account.tokens), 3)
        self.account.failing = {"DELETE": 500}
        cloudflare.revoke(SETTINGS, SECRET, "9001")

    def test_failures_become_fixed_categories(self):
        for failing, category in [
            ({"GET": 401}, "cloudflare_login"),
            ({"GET": 403}, "cloudflare_login"),
            ({"GET": 500}, "cloudflare"),
            ({"POST": 403}, "cloudflare_login"),
            ({"POST": 400}, "cloudflare"),
        ]:
            with self.subTest(failing=failing):
                self.account.failing = failing
                self.refused(category, self.issue, 502)
        self.account.failing = {}
        for rows in (None, {}, [None], [{"id": "../x", "name": "n"}], [{"id": "x"}]):
            with (
                self.subTest(rows=rows),
                patch.object(
                    Account, "result", lambda _, value: json.dumps({"success": True, "result": rows}).encode()
                ),
            ):
                self.refused("cloudflare", lambda: cloudflare.revoke(SETTINGS, SECRET, "9001"), 502)

    def test_only_a_plain_200_carries_a_result(self):
        for method in ("GET", "POST"):
            for status in (201, 202, 206):

                def fetch(asked, *arguments, method=method, status=status):
                    answer = self.account.fetch(asked, *arguments)
                    return (status, answer[1]) if asked == method else answer

                with self.subTest(method=method, status=status), patch.object(cloudflare, "fetch", side_effect=fetch):
                    self.refused("cloudflare", self.issue, 502)
                    if method == "GET":
                        self.refused("cloudflare", lambda: cloudflare.revoke(SETTINGS, SECRET, "9001"), 502)
        # A token created by an answer that was refused is found by its name.
        self.assertEqual(self.account.tokens, [])

    def test_a_list_that_never_ends_is_refused(self):
        endless = iter(range(10**6))

        def fetch(*_):
            return 200, Account.result([{"id": f"t{next(endless)}", "name": "x"}])

        with patch.object(cloudflare, "fetch", side_effect=fetch):
            self.refused("cloudflare", lambda: cloudflare.revoke(SETTINGS, SECRET, "9001"), 502)

    def test_settings_name_one_account_and_keep_a_token_as_long_as_a_job(self):
        for change in (
            {},
            {"ttl_minutes": 45},
            {"ttl_minutes": 60},
            {"prune_expired": "none"},
            {"prune_expired": True},
            {"permissions": {"apply": NAMED}},
            {"permissions": {"preview": {"zone": ["DNS Read"]}, "apply": {"account": ["Account API Tokens Read"]}}},
        ):
            with self.subTest(change=change):
                self.assertTrue(cloudflare.valid_settings(SETTINGS | change))
        for change in [
            {"account_id": "A" * 32},
            {"account_id": "a" * 31},
            {"account_id": None},
            {"ttl_minutes": 44},
            {"ttl_minutes": 61},
            {"ttl_minutes": 50.0},
            {"ttl_minutes": True},
            {"prune_expired": "yes"},
            {"prune_expired": 1},
            {"prune_expired": None},
            {"prune_expired": ["own"]},
            {"zones": []},
            *(
                {"permissions": value}
                for value in (None, {}, [], "DNS Read", {"zones": {}}, {"apply": {}}, {"apply": []})
            ),
            *(
                {"permissions": {"apply": groups}}
                for groups in (
                    {"zone": []},
                    {"zone": "DNS Write"},
                    {"zone": ["DNS Write", "DNS Write"]},
                    {"zone": [f"Group {n} Write" for n in range(257)]},
                    {"zone": [7]},
                    {"zone": ["DNS Write "]},
                    {"zone": ["DNS\nWrite"]},
                    {"zone": ["x" * 129]},
                    {"zone": ["DNS Write"], "user": ["Memberships Read"]},
                    {"account": ["Account API Tokens Write"]},
                    {"account": ["API Tokens Write"]},
                    {"account": ["account api tokens edit"]},
                )
            ),
            *({"permissions": {"preview": {"zone": [name]}}} for name in ("DNS Write", "Cache Purge")),
        ]:
            with self.subTest(change=change):
                self.assertFalse(cloudflare.valid_settings(SETTINGS | change))
        self.assertFalse(cloudflare.valid_settings({}))
