"""The Google Cloud and GitHub calls the broker makes. Every host is fixed."""

import base64
import hashlib
import json
import threading
import time

from .transport import Denied, fetch, json_object

METADATA_TOKEN = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
KMS = "https://cloudkms.googleapis.com/v1/"
STORAGE = "https://storage.googleapis.com/"
GITHUB = "https://api.github.com/"
CONFIG_FILES = ("keys.json", "settings.json")
# The workflow's own config reader refuses larger files, so a larger registry could never be used.
CONFIG_FILE_LIMIT = 131072


def b64(data):
    return base64.b64encode(data).decode()


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def upstream(condition):
    if not condition:
        raise Denied(502, "upstream")


class Cloud:
    def __init__(self, clock=time.time):
        self.clock = clock
        self._access, self._expires = "", 0.0
        self._lock = threading.Lock()

    def _google(self, method, url, body=None, headers=None):
        with self._lock:
            if self.clock() >= self._expires - 60:
                status, data = fetch("GET", METADATA_TOKEN, {"Metadata-Flavor": "Google"})
                grant = json_object(data) or {}
                upstream(status == 200 and isinstance(grant.get("access_token"), str) and grant["access_token"])
                lifetime = grant.get("expires_in")
                self._access = grant["access_token"]
                self._expires = self.clock() + (lifetime if type(lifetime) is int else 0)
            access = self._access
        return fetch(method, url, {"Authorization": "Bearer " + access} | (headers or {}), body)

    def lease(self, bucket, owner_id, check_run_id):
        """Create the job's zero-byte lease object; it exists at most once, so a second call is a replay."""
        status, _ = self._google(
            "PUT",
            f"{STORAGE}{bucket}/leases/{owner_id}/{check_run_id}",
            b"",
            {"x-goog-if-generation-match": "0", "Content-Length": "0"},
        )
        if status == 412:
            raise Denied(409, "replayed")
        upstream(status == 200)

    def sign(self, key_version, message):
        digest = {"sha256": b64(hashlib.sha256(message).digest())}
        status, data = self._google("POST", f"{KMS}{key_version}:asymmetricSign", {"digest": digest})
        signature = (json_object(data) or {}).get("signature")
        if status != 200 or not isinstance(signature, str):
            raise Denied(502, "upstream")
        return base64.b64decode(signature)

    def unwrap(self, key, ciphertext, aad):
        """Decrypt a wrapped key; KMS refuses a ciphertext that was wrapped under other AAD."""
        body = {"ciphertext": ciphertext, "additionalAuthenticatedData": b64(aad.encode())}
        status, data = self._google("POST", f"{KMS}{key}:decrypt", body)
        if status == 400:
            raise Denied(403, "key")
        plaintext = (json_object(data) or {}).get("plaintext")
        if status != 200 or not isinstance(plaintext, str):
            raise Denied(502, "upstream")
        return base64.b64decode(plaintext)

    def _github(self, method, path, token, body=None, limit=1 << 18):
        headers = {
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "infra-broker",
        }
        status, data = fetch(method, GITHUB + path, headers, body, limit)
        return status, json_object(data) or {}

    def installation_token(self, app, repository, permissions, *, repository_id=None, owner_id=None):
        """A token of `app` for exactly one repository with exactly `permissions`.

        The App's private key stays in KMS: only the digest of the App JWT is sent there to sign.
        """
        now = int(self.clock())
        header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        claims = b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": app["client_id"]}).encode())
        unsigned = f"{header}.{claims}"
        assertion = unsigned + "." + b64url(self.sign(app["kms_key_version"], unsigned.encode()))
        status, installation = self._github("GET", f"repos/{repository}/installation", assertion)
        if status == 404:
            raise Denied(403, "installation")
        account = installation.get("account")
        upstream(status == 200 and type(installation.get("id")) is int and isinstance(account, dict))
        if owner_id is not None and str(account.get("id")) != owner_id:
            raise Denied(403, "installation")
        selection = (
            {"repository_ids": [int(repository_id)]}
            if repository_id is not None
            else {"repositories": [repository.split("/", 1)[1]]}
        )
        status, grant = self._github(
            "POST",
            f"app/installations/{installation['id']}/access_tokens",
            assertion,
            {"permissions": permissions} | selection,
        )
        if status in {403, 404, 422}:
            raise Denied(403, "installation")
        token, granted, repositories = grant.get("token"), grant.get("permissions"), grant.get("repositories")
        upstream(status == 201 and isinstance(token, str) and token and isinstance(granted, dict))
        upstream(isinstance(repositories, list) and len(repositories) == 1 and isinstance(repositories[0], dict))
        selected = repositories[0]
        upstream(
            str(selected.get("id")) == repository_id
            if repository_id is not None
            else str(selected.get("full_name")).lower() == repository.lower()
        )
        # GitHub adds `metadata: read` to every installation token.
        upstream(granted == permissions | {"metadata": "read"} or granted == permissions)
        return token

    def config_files(self, token, repository):
        """`config/keys.json` and `config/settings.json` at one commit of the protected `main` branch.

        The branch is resolved once and both files are read from that commit's tree, as ordinary
        file entries only, so one bootstrap never mixes two commits or follows a symlink.
        """
        status, ref = self._github("GET", f"repos/{repository}/git/ref/heads/main", token)
        target = ref.get("object") if isinstance(ref.get("object"), dict) else {}
        commit = target.get("sha")
        upstream(
            status == 200
            and ref.get("ref") == "refs/heads/main"
            and target.get("type") == "commit"
            and isinstance(commit, str)
        )
        directory = self._tree(token, repository, commit).get("config", {})
        # A submodule entry would name another repository's commit, not a directory of this one.
        upstream(not directory or (directory.get("type") == "tree" and directory.get("mode") == "040000"))
        blobs = self._tree(token, repository, directory.get("sha"))
        files = {}
        for name in CONFIG_FILES:
            entry = blobs.get(name)
            if entry is None:
                continue
            size = entry.get("size")
            upstream(entry.get("mode") == "100644" and entry.get("type") == "blob" and type(size) is int)
            upstream(size <= CONFIG_FILE_LIMIT)
            status, blob = self._github("GET", f"repos/{repository}/git/blobs/{entry['sha']}", token, limit=1 << 19)
            upstream(status == 200 and blob.get("encoding") == "base64" and isinstance(blob.get("content"), str))
            files[name] = base64.b64decode(blob["content"])
        return commit, files

    def _tree(self, token, repository, sha):
        if not isinstance(sha, str):
            return {}
        status, tree = self._github("GET", f"repos/{repository}/git/trees/{sha}", token, limit=1 << 21)
        entries = tree.get("tree")
        upstream(status == 200 and tree.get("truncated") is False and isinstance(entries, list))
        return {entry["path"]: entry for entry in entries if isinstance(entry, dict) and "path" in entry}
