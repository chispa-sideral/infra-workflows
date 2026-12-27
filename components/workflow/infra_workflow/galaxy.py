"""The pinned Ansible collections: downloaded from Galaxy or a mirror, kept for later runs, and checked on every use."""

from datetime import UTC, datetime, timedelta
import fcntl
from http.client import HTTPException, IncompleteRead
from io import BytesIO
import os
import tarfile
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, urlopen
import zipfile

from . import redaction
from .contracts import require, sha256
from .github import NoRedirect
from .opentofu import ToolFailure

COLLECTION_URL = "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts/"
# Holds archives by SHA-256. It is not trusted either: what it sends must have the pinned digest.
MIRROR_URL = "https://dl.alai.sh/sha256/"
# Name, version and archive SHA-256. ansible-core redirects its `ansible.builtin.json` callback to ansible.posix.
COLLECTIONS = (
    ("microsoft.ad", "1.12.1", "54c949639f5db705ca23140a20e7b0e3a724a44d805fd7edc664568faae5943b"),
    ("ansible.windows", "3.9.2", "d1452eb1fa6b55ec75a81be32daa08e9ab0d5086dc3ad5ec8687e3a80b366422"),
    ("ansible.posix", "2.2.2", "00a58c5d804c9adc99c3c3dc1b9f2246f4bb5f7337941440e0956f0e31c3b82b"),
)
# The directory in the runner's scratch and the workflow artifact that keep the archives.
STORE = "infra-ansible-collections"
ARCHIVE_LIMIT = 16 * (1 << 20)
ARTIFACT_LIMIT = 32 * (1 << 20)
# Seconds before the second and the third attempt.
RETRY_DELAYS = (2, 8)
# Seconds one attempt may stay silent, and may spend on the body. The largest archive is below 1 MiB.
SILENCE_LIMIT, BODY_LIMIT = 20, 60
RENEWAL = timedelta(days=7)


def archive_name(name, version):
    return f"{name.replace('.', '-')}-{version}.tar.gz"


def stored(path, digest):
    """The file's bytes if they are the pinned archive, else None: whoever wrote the file is not trusted."""
    if not path.is_file():
        return None
    with path.open("rb") as stream:
        data = stream.read(ARCHIVE_LIMIT + 1)
    return data if sha256(data) == digest else None


def keep(path, data):
    """Replace the file whole, never writing through a link that is already there."""
    descriptor, temporary = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
    os.replace(temporary, path)


def body(response):
    """At most one byte more than an archive may have, within the time limit however slowly it arrives."""
    data, deadline = bytearray(), time.monotonic() + BODY_LIMIT
    while len(data) <= ARCHIVE_LIMIT and (chunk := response.read1(1 << 16)):
        data += chunk
        if time.monotonic() > deadline:
            raise TimeoutError
    # What is left of the announced length: a cut connection ends such a read without an error.
    if len(data) <= ARCHIVE_LIMIT and getattr(response, "length", None):
        raise IncompleteRead(b"")
    return bytes(data)


def fetch(url, send):
    """The body, or None with the host that failed, the kind of failure and its HTTP status, if it had one."""
    for delay in (*RETRY_DELAYS, None):
        host, status = urlsplit(url).hostname, {}
        # A new one for each attempt: urllib rewrites a request that it sends through a proxy.
        request = Request(url, headers={"User-Agent": "infra-workflows"})
        try:
            with send(request, timeout=SILENCE_LIMIT) as response:
                return body(response), None, {}
        except HTTPError as error:
            error.close()
            # The host that answered, after any redirect. Never the whole URL, which may be signed.
            # An address of another kind is a redirect that urllib refused: header text, not a host.
            answered = urlsplit(error.url)
            host = answered.hostname if answered.scheme == "https" else host
            problem = f"HTTP {error.code}"
            status = {"http_status": error.code}
            if error.code < 500:
                break
        # urllib raises ValueError for a redirect to a malformed address.
        except (OSError, HTTPException, ValueError) as error:
            # Only the kind of failure: its text may quote a proxy or an address.
            reason = getattr(error, "reason", None)
            problem = type(reason if isinstance(reason, Exception) else error).__name__
        if delay is not None:
            time.sleep(delay)
    return None, f"{host}: {problem}", status


def download(name, version, digest):
    """The pinned archive from Galaxy, or from the mirror when Galaxy does not deliver one."""
    failures = []
    for url, send in (
        (COLLECTION_URL + archive_name(name, version), urlopen),
        # The mirror needs no redirect, and must not choose where a job with credentials sends a request.
        (f"{MIRROR_URL}{digest[:2]}/{digest}.tar.gz", build_opener(NoRedirect).open),
    ):
        data, problem, status = fetch(url, send)
        if data is not None:
            require(sha256(data) == digest, f"{name} collection digest differs at {urlsplit(url).hostname}")
            return data
        failures.append((problem, status))
    problems = ", then from ".join(problem for problem, _ in failures)
    failure = ToolFailure(
        redaction.redacted(f"could not download Ansible collection {name} {version} from {problems}"),
        # Galaxy's own status: the mirror is asked only because of it.
        {"stage": "collection_download", **failures[0][1]},
    )
    failure.detail = str(failure)
    raise failure


def install(directory, store):
    """Extract every pinned collection, each from the same bytes that were checked."""
    store.mkdir(mode=0o700, exist_ok=True)
    for name, version, digest in COLLECTIONS:
        path = store / archive_name(name, version)
        with (store / "download.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = stored(path, digest)
            if data is None:
                data = download(name, version, digest)
                keep(path, data)
        with tarfile.open(fileobj=BytesIO(data)) as archive:
            archive.extractall(directory / "ansible_collections" / name.replace(".", "/"), filter="data")


def artifact_zip(client, repository, artifact_id):
    """One workflow artifact, in memory. GitHub redirects to a signed URL, which must not get the token."""
    request = Request(
        f"https://api.github.com/repos/{repository}/actions/artifacts/{artifact_id}/zip", headers=client.headers
    )
    try:
        build_opener(NoRedirect).open(request, timeout=30).close()
    except HTTPError as error:
        error.close()
        location = error.headers["Location"]
    else:
        raise ValueError("artifact download was not redirected")
    require(location.startswith("https://"), "artifact download needs HTTPS")
    with urlopen(location, timeout=60) as response:
        data = response.read(ARTIFACT_LIMIT + 1)
    require(len(data) <= ARTIFACT_LIMIT, "artifact exceeds limit")
    return zipfile.ZipFile(BytesIO(data))


def restore(client, repository, store):
    """Fill `store` from the newest artifacts; whether the newest alone is complete and not about to expire.

    Any workflow of the repository, on any branch, can write such an artifact. So nothing of it is
    unpacked: only the pinned names are read, in memory, and only the pinned bytes are written.
    """
    store.mkdir(mode=0o700, exist_ok=True)
    missing = {archive_name(name, version): digest for name, version, digest in COLLECTIONS}
    listed = client.get(f"repos/{repository}/actions/artifacts?name={STORE}&per_page=30")["artifacts"]
    usable = [item for item in listed if not item["expired"] and item["size_in_bytes"] <= ARTIFACT_LIMIT]
    renewal = (datetime.now(UTC) + RENEWAL).strftime("%Y-%m-%dT%H:%M:%SZ")
    for item in usable[:3]:
        try:
            with artifact_zip(client, repository, item["id"]) as archive:
                for name in missing.keys() & set(archive.namelist()):
                    with archive.open(name) as stream:
                        data = stream.read(ARCHIVE_LIMIT + 1)
                    if sha256(data) == missing[name]:
                        keep(store / name, data)
                        del missing[name]
        except Exception:
            # A damaged artifact must not hide an older good one.
            continue
        if not missing:
            # Otherwise the caller uploads again, so that bad artifacts cannot push the last good one out of reach.
            return item is listed[0] and (item["expires_at"] or "") > renewal
    return False
