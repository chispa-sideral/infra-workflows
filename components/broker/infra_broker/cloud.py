"""The Google Cloud and GitHub calls the broker makes. Every host is fixed."""

import base64
import hashlib
import json
import re
import threading
import time
from urllib.parse import quote

from .transport import Denied, fetch, json_object

METADATA_TOKEN = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
KMS = "https://cloudkms.googleapis.com/v1/"
STORAGE = "https://storage.googleapis.com/"
GITHUB = "https://api.github.com/"
CONFIG_FILES = ("keys.json", "settings.json")
# The workflow's own config reader refuses larger files, so a larger registry could never be used.
CONFIG_FILE_LIMIT = 131072
SCOPE_FILES = ("scope.md", "scope.md.sig")
# The workflow's own bound on a scope and on its signature.
SCOPE_FILE_LIMIT = 16384
OBJECT_ID = re.compile(r"[a-f0-9]{40}")
BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,254}")


def b64(data):
    return base64.b64encode(data).decode()


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def upstream(condition):
    if not condition:
        raise Denied(502, "upstream")


def scope(condition):
    """A fact about the repository being read, not a failure of the API that reports it."""
    if not condition:
        raise Denied(403, "scope")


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

    def lease(self, bucket, owner_id, check_run_id, content=b""):
        """Create one of the job's lease objects; each exists at most once, so a second call is a replay."""
        status, _ = self._google(
            "PUT",
            f"{STORAGE}{bucket}/leases/{owner_id}/{check_run_id}",
            content,
            {"x-goog-if-generation-match": "0", "Content-Length": str(len(content))},
        )
        if status == 412:
            raise Denied(409, "replayed")
        upstream(status == 200)

    def leased(self, bucket, owner_id, check_run_id):
        """The JSON object in a lease object, or None when the job never took it."""
        status, data = self._google("GET", f"{STORAGE}{bucket}/leases/{owner_id}/{check_run_id}")
        if status == 404:
            return None
        content = json_object(data)
        upstream(status == 200 and content is not None)
        return content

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
        """A token of `app` for exactly one repository with exactly `permissions`."""
        return self._mint(app, repository, permissions, repository_id, owner_id)[0]

    def reader(self, app, repository, owner_id):
        """A `contents: read` token of `app` for one repository of `owner_id`, selected by name, and its ID."""
        token, selected = self._mint(app, repository, {"contents": "read"}, None, owner_id)
        upstream(type(selected.get("id")) is int)
        return token, str(selected["id"])

    def _mint(self, app, repository, permissions, repository_id, owner_id):
        """The token and the one repository GitHub says it is for.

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
        if status == 422:
            # The installation was just found by this repository, so what it lacks is a permission.
            raise Denied(403, "app_permission")
        if status in {403, 404}:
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
        return token, selected

    def _head(self, token, repository, branch):
        """The commit a branch points at now, or None when the repository has no such branch."""
        status, ref = self._github("GET", f"repos/{repository}/git/ref/heads/{quote(branch)}", token)
        if status == 404:
            return None
        target = ref.get("object") if isinstance(ref.get("object"), dict) else {}
        commit = target.get("sha")
        upstream(
            status == 200
            and ref.get("ref") == "refs/heads/" + branch
            and target.get("type") == "commit"
            and isinstance(commit, str)
        )
        return commit

    def config_files(self, token, repository, names=CONFIG_FILES, refusal=None):
        """The named `config/` files at one commit of the protected `main` branch.

        The branch is resolved once and every file is read from that commit's tree, as ordinary
        file entries only, so one request never mixes two commits or follows a symlink. An entry
        that is not an ordinary bounded file is an upstream failure, or a `403` named `refusal`
        for a caller that reports what a repository holds as a refusal.
        """

        def ordinary(condition):
            if not condition:
                raise Denied(403, refusal) if refusal else Denied(502, "upstream")

        commit = self._head(token, repository, "main")
        upstream(commit is not None)
        directory = self._tree(token, repository, commit).get("config", {})
        # A submodule entry would name another repository's commit, not a directory of this one.
        ordinary(not directory or (directory.get("type") == "tree" and directory.get("mode") == "040000"))
        blobs = self._tree(token, repository, directory.get("sha"))
        files = {}
        for name in names:
            entry = blobs.get(name)
            if entry is None:
                continue
            size = entry.get("size")
            ordinary(entry.get("mode") == "100644" and entry.get("type") == "blob" and type(size) is int)
            ordinary(size <= CONFIG_FILE_LIMIT)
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

    def repository(self, token, repository):
        """The repository's IDs, canonical name and default branch, as GitHub reports them."""
        status, facts = self._github("GET", f"repos/{repository}", token)
        owner = facts.get("owner") if isinstance(facts.get("owner"), dict) else {}
        upstream(
            status == 200
            and type(facts.get("id")) is int
            and type(owner.get("id")) is int
            and all(isinstance(facts.get(name), str) for name in ("full_name", "default_branch"))
        )
        return {name: str(facts[name]) for name in ("id", "full_name", "default_branch")} | {
            "owner_id": str(owner["id"])
        }

    def scope_files(self, token, repository, branch):
        """`infra/scope.md` and its signature at the head of `branch`, resolved once."""
        scope(bool(BRANCH.fullmatch(branch)) and all(part not in {"", ".", ".."} for part in branch.split("/")))
        commit = self._head(token, repository, branch)
        scope(commit is not None)
        upstream(bool(OBJECT_ID.fullmatch(commit)))
        return self.committed_scope(token, repository, commit)

    def merged_head(self, token, repository, commit):
        """The pull request head that GitHub's test merge `commit` was made from: its second parent."""
        status, merge = self._github("GET", f"repos/{repository}/git/commits/{commit}", token)
        scope(status != 404)
        parents = merge.get("parents")
        upstream(status == 200 and isinstance(parents, list))
        scope(len(parents) == 2)
        head = parents[1].get("sha") if isinstance(parents[1], dict) else None
        upstream(isinstance(head, str) and bool(OBJECT_ID.fullmatch(head)))
        return head

    def committed_scope(self, token, repository, commit, names=SCOPE_FILES):
        """`infra/scope.md` and its signature, or other `names` beside them, in the tree of `commit`.

        The checks are the workflow's own for a scope read through the API: untruncated trees of
        unique entries, ordinary bounded blobs, and bytes that hash to the object ID the tree names.
        """
        directory = self._entries(token, repository, commit).get("infra")
        scope(directory is not None and directory.get("mode") == "040000" and directory.get("type") == "tree")
        upstream(isinstance(directory.get("sha"), str) and bool(OBJECT_ID.fullmatch(directory["sha"])))
        entries = self._entries(token, repository, directory["sha"])
        return tuple(self._blob(token, repository, entries.get(name)) for name in names)

    def _entries(self, token, repository, sha):
        status, tree = self._github("GET", f"repos/{repository}/git/trees/{sha}", token, limit=1 << 21)
        entries = tree.get("tree")
        upstream(status == 200 and type(tree.get("truncated")) is bool and isinstance(entries, list))
        scope(tree["truncated"] is False)
        upstream(
            all(
                isinstance(entry, dict)
                and isinstance(entry.get("path"), str)
                and bool(entry["path"])
                and "/" not in entry["path"]
                and entry["path"] not in {".", ".."}
                for entry in entries
            )
        )
        named = {entry["path"]: entry for entry in entries}
        upstream(len(named) == len(entries))
        return named

    def _blob(self, token, repository, entry):
        scope(
            entry is not None
            and entry.get("mode") == "100644"
            and entry.get("type") == "blob"
            and type(entry.get("size")) is int
            and 0 < entry["size"] <= SCOPE_FILE_LIMIT
        )
        upstream(isinstance(entry.get("sha"), str) and bool(OBJECT_ID.fullmatch(entry["sha"])))
        status, blob = self._github("GET", f"repos/{repository}/git/blobs/{entry['sha']}", token)
        upstream(status == 200 and blob.get("encoding") == "base64" and isinstance(blob.get("content"), str))
        try:
            raw = base64.b64decode(blob["content"].replace("\n", "").replace("\r", ""), validate=True)
        except ValueError:
            raise Denied(502, "upstream") from None
        upstream(len(raw) == entry["size"])
        upstream(hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest() == entry["sha"])
        return raw
