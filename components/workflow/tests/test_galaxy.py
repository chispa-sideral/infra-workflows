"""The pinned Ansible collections: what a kept archive must prove, and how a failed download is reported."""

from contextlib import ExitStack
from email.message import Message
from http.client import IncompleteRead
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from itertools import count
from pathlib import Path
import tarfile
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
import zipfile

from infra_workflow import galaxy, redaction
from infra_workflow.contracts import Rejected, sha256
from infra_workflow.github import GitHub
from infra_workflow.job import failure_diagnostic
from infra_workflow.opentofu import ToolFailure

SIGNED = "https://user:url-password@store.example.invalid/archive?sig=signed-value"


def tarball(text):
    body = BytesIO()
    with tarfile.open(fileobj=body, mode="w:gz") as archive:
        member = tarfile.TarInfo("README.md")
        member.size = len(text)
        archive.addfile(member, BytesIO(text))
    return body.getvalue()


def zipped(files):
    body = BytesIO()
    with zipfile.ZipFile(body, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return body.getvalue()


def refusal(status, url=SIGNED, location=None):
    headers = Message()
    if location:
        headers["Location"] = location
    return HTTPError(url, status, "private reason", headers, BytesIO(b"private body"))


ONE, TWO = tarball(b"one"), tarball(b"two")
FIRST, SECOND = "example-one-1.0.0.tar.gz", "example-two-2.0.0.tar.gz"


class StoreCase(unittest.TestCase):
    def setUp(self):
        area = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory, self.store = area / "collections", area / "store"
        pins = (("example.one", "1.0.0", sha256(ONE)), ("example.two", "2.0.0", sha256(TWO)))
        self.enterContext(patch.object(galaxy, "COLLECTIONS", pins))
        self.enterContext(patch.object(redaction, "_secrets", set()))
        self.sleep = self.enterContext(patch.object(galaxy.time, "sleep"))
        self.urlopen = self.enterContext(patch.object(galaxy, "urlopen"))
        self.mirror = self.enterContext(patch.object(galaxy, "build_opener")).return_value.open

    def installed(self):
        return {path.parent.name: path.read_bytes() for path in self.directory.rglob("README.md")}

    def kept(self):
        return {path.name: path.read_bytes() for path in self.store.glob("*.tar.gz")}


class InstallTests(StoreCase):
    def test_a_kept_archive_is_used_only_with_the_pinned_digest(self):
        self.urlopen.side_effect = [BytesIO(ONE), BytesIO(TWO)]
        galaxy.install(self.directory, self.store)
        self.assertEqual(self.kept(), {FIRST: ONE, SECOND: TWO})
        galaxy.install(self.directory, self.store)
        self.assertEqual(self.urlopen.call_count, 2)
        # A valid archive of something else, and a link that a write must not follow.
        outside = self.store.parent / "outside"
        outside.write_bytes(b"untouched")
        (self.store / FIRST).write_bytes(tarball(b"poisoned"))
        (self.store / SECOND).unlink()
        (self.store / SECOND).symlink_to(outside)
        self.urlopen.side_effect = [BytesIO(ONE), BytesIO(TWO)]
        galaxy.install(self.directory, self.store)
        self.assertEqual(self.urlopen.call_count, 4)
        self.assertEqual(self.kept(), {FIRST: ONE, SECOND: TWO})
        self.assertEqual(self.installed(), {"one": b"one", "two": b"two"})
        self.assertEqual(outside.read_bytes(), b"untouched")

    def test_another_archive_is_neither_kept_nor_extracted_whoever_sent_it(self):
        for answer, host in [(BytesIO(tarball(b"another")), "galaxy.ansible.com"), (refusal(404), "dl.alai.sh")]:
            with self.subTest(host):
                self.urlopen.side_effect = [answer]
                self.mirror.side_effect = [BytesIO(tarball(b"another"))]
                with self.assertRaisesRegex(Rejected, f"example.one collection digest differs at {host}"):
                    galaxy.install(self.directory, self.store)
                self.assertEqual((self.kept(), self.installed()), ({}, {}))

    def test_a_passing_outage_is_retried(self):
        for outage in (refusal(503), URLError(TimeoutError()), ConnectionResetError(), IncompleteRead(b"")):
            with self.subTest(type(outage).__name__):
                self.sleep.reset_mock()
                self.urlopen.side_effect = [outage, BytesIO(ONE)]
                self.assertEqual(galaxy.download("example.one", "1.0.0", sha256(ONE)), ONE)
                self.sleep.assert_called_once_with(galaxy.RETRY_DELAYS[0])

    def test_the_mirror_is_asked_by_digest_only_after_galaxy_failed(self):
        self.urlopen.side_effect = [refusal(503)] * 3
        self.mirror.side_effect = [BytesIO(ONE)]
        self.assertEqual(galaxy.download("example.one", "1.0.0", sha256(ONE)), ONE)
        requests = [call.args[0] for call in [*self.urlopen.call_args_list, *self.mirror.call_args_list]]
        digest = sha256(ONE)
        self.assertEqual(
            [request.full_url for request in requests],
            [galaxy.COLLECTION_URL + FIRST] * 3 + [f"https://dl.alai.sh/sha256/{digest[:2]}/{digest}.tar.gz"],
        )
        # Sent through a proxy, a request is changed, so no attempt may reuse one.
        self.assertEqual(len({id(request) for request in requests}), 4)
        # The mirror refuses the default agent of urllib.
        self.assertEqual({request.get_header("User-agent") for request in requests}, {"infra-workflows"})

    def test_a_failed_download_names_status_hosts_and_collection_and_nothing_private(self):
        subject = "could not download Ansible collection example.one 1.0.0 from "
        proxy = URLError(OSError("Tunnel connection failed: proxy-password"))
        for failure, attempts, problem, status in [
            (refusal(503, galaxy.COLLECTION_URL), 3, "galaxy.ansible.com: HTTP 503", {"http_status": 503}),
            (refusal(502), 3, "store.example.invalid: HTTP 502", {"http_status": 502}),
            (refusal(404), 1, "store.example.invalid: HTTP 404", {"http_status": 404}),
            (proxy, 3, "galaxy.ansible.com: OSError", {}),
            (IncompleteRead(b"private"), 3, "galaxy.ansible.com: IncompleteRead", {}),
        ]:
            with self.subTest(problem):
                self.urlopen.reset_mock()
                self.urlopen.side_effect = [failure] * attempts
                self.mirror.side_effect = [refusal(403, galaxy.MIRROR_URL)]
                with self.assertRaises(ToolFailure) as raised:
                    galaxy.install(self.directory, self.store)
                self.assertEqual(self.urlopen.call_count, attempts)
                message = f"{subject}{problem}, then from dl.alai.sh: HTTP 403"
                self.assertEqual(str(raised.exception), message)
                self.assertEqual(raised.exception.detail, message)
                self.assertEqual(failure_diagnostic(raised.exception), {"stage": "collection_download"} | status)

    def test_a_body_that_trickles_in_is_given_up(self):
        self.urlopen.side_effect = [BytesIO(ONE) for _ in range(3)]
        self.mirror.side_effect = [BytesIO(ONE) for _ in range(3)]
        with patch.object(galaxy.time, "monotonic", side_effect=count(step=galaxy.BODY_LIMIT + 1)):
            with self.assertRaisesRegex(ToolFailure, "galaxy.ansible.com: TimeoutError, then from dl.alai.sh: Timeout"):
                galaxy.download("example.one", "1.0.0", sha256(ONE))


class TransportTests(unittest.TestCase):
    """The same download against a real server, for what a stand-in for urllib cannot show."""

    def setUp(self):
        self.answers, self.paths = {}, []

        def answer(handler):
            self.paths.append(handler.path)
            status, headers, data = self.answers[handler.path].pop(0)
            handler.send_response(status)
            for name, value in headers.items():
                handler.send_header(name, value)
            handler.end_headers()
            handler.wfile.write(data)

        methods = {"do_GET": answer, "log_message": lambda *arguments: None}
        handler = type("Handler", (BaseHTTPRequestHandler,), methods)
        server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), handler))
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.address = f"http://127.0.0.1:{server.server_port}"
        self.enterContext(patch.object(galaxy, "COLLECTION_URL", self.address + "/galaxy/"))
        self.enterContext(patch.object(galaxy, "MIRROR_URL", self.address + "/mirror/"))
        self.enterContext(patch.object(galaxy, "RETRY_DELAYS", (0,)))
        self.enterContext(patch.dict("os.environ", {"no_proxy": "127.0.0.1"}))

    def test_a_cut_connection_is_retried_rather_than_taken_for_another_archive(self):
        length = {"Content-Length": str(len(ONE))}
        self.answers["/galaxy/" + FIRST] = [(200, length, ONE[:20]), (200, length, ONE)]
        self.assertEqual(galaxy.download("example.one", "1.0.0", sha256(ONE)), ONE)

    def test_only_galaxy_may_redirect(self):
        digest = sha256(ONE)
        mirror = f"/mirror/{digest[:2]}/{digest}.tar.gz"
        elsewhere = {"Location": self.address + "/elsewhere"}
        self.answers = {"/galaxy/" + FIRST: [(302, elsewhere, b"")], "/elsewhere": [(200, {}, ONE)]}
        self.assertEqual(galaxy.download("example.one", "1.0.0", digest), ONE)
        for location, problem, attempts in [
            (elsewhere["Location"], "HTTP 302", 1),
            ("x://header text/", "HTTP 302", 1),
            ("http://[header", "ValueError", 2),
        ]:
            with self.subTest(location):
                self.paths.clear()
                refused = (302, {"Location": location}, b"")
                self.answers = {"/galaxy/" + FIRST: [(404, {}, b"")], mirror: [refused] * attempts}
                with self.assertRaises(ToolFailure) as raised:
                    galaxy.download("example.one", "1.0.0", digest)
                self.assertRegex(str(raised.exception), f"then from 127.0.0.1: {problem}$")
                self.assertEqual(self.paths, ["/galaxy/" + FIRST, *[mirror] * attempts])


class RestoreTests(StoreCase):
    def restore(self, *artifacts, **changes):
        """Restore from these artifact bodies, the newest first."""
        listed = [
            {"id": number, "expired": False, "size_in_bytes": 1, "expires_at": "2999-01-01T00:00:00Z"} | changes
            for number in range(len(artifacts))
        ]
        client = GitHub("offline-token")
        self.urlopen.side_effect = [BytesIO(body) for body in artifacts]
        with ExitStack() as patches:
            patches.enter_context(patch.object(client, "get", return_value={"artifacts": listed}))
            api = patches.enter_context(patch.object(galaxy, "build_opener")).return_value.open
            api.side_effect = [refusal(302, location=SIGNED) for _ in artifacts]
            result = galaxy.restore(client, "owner/consumer", self.store)
        self.assertEqual([call.args for call in self.urlopen.call_args_list], [(SIGNED,)] * self.urlopen.call_count)
        self.urlopen.reset_mock()
        return result

    def test_kept_archives_are_restored_and_then_need_no_download(self):
        self.assertTrue(self.restore(zipped({FIRST: ONE, SECOND: TWO})))
        self.urlopen.side_effect = AssertionError("no download expected")
        galaxy.install(self.directory, self.store)
        self.assertEqual(self.installed(), {"one": b"one", "two": b"two"})

    def test_only_pinned_bytes_under_pinned_names_are_written(self):
        poisoned = zipped({FIRST: tarball(b"poisoned"), "../escaped": b"x", "/absolute": b"x", "extra.tar.gz": ONE})
        self.assertFalse(self.restore(poisoned))
        self.assertEqual(list(self.store.iterdir()), [])
        self.assertEqual([path.name for path in self.store.parent.iterdir()], ["store"])

    def test_an_older_good_artifact_is_found_behind_bad_ones_and_uploaded_again(self):
        self.assertFalse(self.restore(b"not a zip", zipped({FIRST: b"poisoned"}), zipped({FIRST: ONE, SECOND: TWO})))
        self.assertEqual(self.kept(), {FIRST: ONE, SECOND: TWO})

    def test_what_is_incomplete_or_about_to_expire_is_uploaded_again(self):
        self.assertFalse(self.restore(zipped({FIRST: ONE})))
        self.assertEqual(self.kept(), {FIRST: ONE})
        self.assertFalse(self.restore(zipped({FIRST: ONE, SECOND: TWO}), expires_at="2000-01-01T00:00:00Z"))
        self.assertEqual(self.kept(), {FIRST: ONE, SECOND: TWO})

    def test_expired_and_oversized_artifacts_are_not_fetched(self):
        for changes in ({"expired": True}, {"size_in_bytes": galaxy.ARTIFACT_LIMIT + 1}):
            with self.subTest(changes):
                self.assertFalse(self.restore(zipped({FIRST: ONE, SECOND: TWO}), **changes))
                self.assertEqual(self.kept(), {})

    def test_the_token_goes_to_github_alone(self):
        client = GitHub("offline-token")
        self.urlopen.side_effect = [BytesIO(zipped({}))]
        with patch.object(galaxy, "build_opener") as opener:
            opener.return_value.open.side_effect = [refusal(302, location=SIGNED)]
            galaxy.artifact_zip(client, "owner/consumer", 7)
            (request,) = opener.return_value.open.call_args.args
        self.assertEqual(request.host, "api.github.com")
        self.assertEqual(request.get_header("Authorization"), "Bearer offline-token")
        opener.assert_called_once_with(galaxy.NoRedirect)
        # The signed address alone, without a request object that could carry headers.
        self.urlopen.assert_called_once_with(SIGNED, timeout=60)


if __name__ == "__main__":
    unittest.main()
