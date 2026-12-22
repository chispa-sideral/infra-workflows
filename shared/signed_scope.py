"""Exact-byte consumer authority, checked against executor-owned signer admission."""

import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

import yaml

from .contracts import Rejected, UniqueLoader, digest, require

NAMESPACE = "infra-workflows-scope"
# `environment` is ignored and `infrastructure_path` is always `infra`: a consumer has
# one root. Already-signed scopes carry both, so both stay required fields.
FIELDS = {"schema_version", "repository", "repository_id", "owner_id", "ref", "environment", "infrastructure_path"}
OPTIONAL_FIELDS = {"exports"}
EXPORT_NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,127}")
SCOPE_PATH = "infra/scope.md"


JOB_CONTEXT = frozenset({"repository", "repository_id", "owner_id"})


# Bytes, not text: ssh-keygen treats fewer characters as whitespace than Python does.
SIGNER_LINE = re.compile(
    rb"(#[\x20-\x7e\t]*)?|[\x21\x22\x24-\x7e][\x21-\x7e]* namespaces=\"infra-workflows-scope\" "
    rb"(ssh-[a-z0-9-]+|sk-[a-z0-9@.-]+|ecdsa-[a-z0-9-]+) [A-Za-z0-9+/=]+( [\x20-\x7e]*)?"
)


def parse_signers(data):
    """Validate `config/allowed_signers` bytes. Any listed key may sign any scope in this state repo."""
    require(isinstance(data, bytes) and 0 < len(data) <= 65536, "bounded scope signer admission required")
    lines = data.removesuffix(b"\n").split(b"\n")
    # Each entry is a plain key limited to the scope namespace; no other options such as cert-authority.
    require(
        all(SIGNER_LINE.fullmatch(line) for line in lines),
        "each scope signer must be a plain key limited to the infra-workflows-scope namespace",
    )
    require(any(line and not line.startswith(b"#") for line in lines), "at least one scope signer is required")
    return data if data.endswith(b"\n") else data + b"\n"


def parse_exports(raw_exports):
    """Validate optional `exports` frontmatter mapping sensitive output names to age recipients."""
    from .runtime import AGE_RECIPIENT_PATTERN

    require(isinstance(raw_exports, dict) and len(raw_exports) <= 64, "invalid scope exports")
    exports = {}
    for name, recipients in raw_exports.items():
        require(isinstance(name, str) and EXPORT_NAME_PATTERN.fullmatch(name), "invalid scope export name")
        if recipients is None or recipients == []:
            exports[name] = []
            continue
        require(
            isinstance(recipients, list)
            and 1 <= len(recipients) <= 64
            and all(isinstance(key, str) and AGE_RECIPIENT_PATTERN.fullmatch(key) for key in recipients)
            and len(recipients) == len(set(recipients)),
            "invalid scope export recipients",
        )
        exports[name] = list(recipients)
    return exports


def document(raw, expected, required=JOB_CONTEXT):
    require(isinstance(raw, bytes) and 0 < len(raw) <= 16384, "scope exceeds review budget or is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as error:
        raise Rejected("scope must be UTF-8") from error
    match = re.fullmatch(r"---\r?\n(.*?)\r?\n---\r?\n(.+)", text, re.DOTALL)
    if match is None:
        raise Rejected("scope requires YAML frontmatter and a permission document")
    try:
        header = yaml.load(match[1], Loader=UniqueLoader)
    except (yaml.YAMLError, RecursionError) as error:
        raise Rejected("invalid scope frontmatter") from error
    require(
        isinstance(header, dict)
        and type(header.get("schema_version")) is int
        and header["schema_version"] in {1, 2, 3},
        "unsupported scope schema",
    )
    require(FIELDS <= set(header) <= FIELDS | OPTIONAL_FIELDS, "invalid scope frontmatter fields")
    # The signed ref is the admitted ref; callers that already know it may pass it too.
    require(
        set(required) <= set(expected) <= FIELDS - {"schema_version", "environment"},
        "complete admitted scope context required",
    )
    require(
        all(isinstance(value, str) and value and value == header.get(key) for key, value in expected.items()),
        "signed scope belongs to another execution context",
    )
    require(
        re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", header["repository"])
        and header["repository"].split("/")[1] not in {".", ".."},
        "invalid scope repository",
    )
    require(
        all(re.fullmatch(r"[1-9][0-9]{0,19}", header[key]) for key in ["repository_id", "owner_id"]),
        "numeric scope repository and owner IDs required",
    )
    require(
        isinstance(header["ref"], str)
        and re.fullmatch(r"refs/heads/[A-Za-z0-9][A-Za-z0-9._/-]*", header["ref"])
        and all(part not in {"", ".", ".."} for part in header["ref"].split("/"))
        and not header["ref"].endswith(".lock"),
        "invalid scope ref",
    )
    require(isinstance(header["environment"], str), "invalid scope environment")
    require(header["infrastructure_path"] == "infra", "infrastructure_path must be infra: one root per repository")
    if "exports" in header:
        header["exports"] = parse_exports(header["exports"])
    require(bool(match[2].strip()), "scope permission document is empty")
    return header, text


def verify(raw, signature, allowed_signers, expected, required=JOB_CONTEXT):
    """The caller supplies trusted signer bytes, never a consumer-selected path.

    The signature is checked over the raw bytes before the document is parsed.
    """
    require(isinstance(raw, bytes) and 0 < len(raw) <= 16384, "scope exceeds review budget or is empty")
    require(isinstance(signature, bytes) and 0 < len(signature) <= 16384, "scope signature missing or oversized")
    require(
        isinstance(allowed_signers, bytes) and 0 < len(allowed_signers) <= 65536,
        "executor-owned signer admission is missing or oversized",
    )
    with tempfile.TemporaryDirectory(prefix="infra-scope-") as area:
        signers = Path(area) / "allowed_signers"
        detached = Path(area) / "scope.sig"
        signers.write_bytes(allowed_signers)
        detached.write_bytes(signature)
        result = subprocess.run(
            ["ssh-keygen", "-Y", "find-principals", "-f", str(signers), "-s", str(detached)],
            capture_output=True,
            timeout=15,
        )
        require(result.returncode == 0, "scope signer is not admitted by the executor")
        principals = result.stdout.decode("utf-8").splitlines()
        require(0 < len(principals) <= 32, "scope signer admission is ambiguous or missing")
        signer = None
        for principal in principals:
            result = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(signers),
                    "-I",
                    principal,
                    "-n",
                    NAMESPACE,
                    "-s",
                    str(detached),
                ],
                input=raw,
                capture_output=True,
                timeout=15,
            )
            if result.returncode == 0:
                signer = principal
                break
        require(signer is not None, "scope signature does not authenticate the exact document")
    header, text = document(raw, expected, required)
    return {
        "scope": text,
        "context": {key: header[key] for key in FIELDS},
        "exports": header.get("exports", {}),
        "scope_sha256": hashlib.sha256(raw).hexdigest(),
        "signature_sha256": hashlib.sha256(signature).hexdigest(),
        "signer": signer,
        "signers_sha256": hashlib.sha256(allowed_signers).hexdigest(),
    }


def committed(consumer, source_sha, scope_path):
    """The raw scope and signature bytes in the identified Git tree, independently of working files."""
    require(re.fullmatch(r"[a-f0-9]{40}", source_sha or ""), "exact scope source commit required")

    def blob(path, limit):
        result = subprocess.run(
            ["git", "-C", str(consumer), "ls-tree", source_sha, "--", path], capture_output=True, timeout=15
        )
        require(result.returncode == 0, "scope source commit is unavailable")
        record = result.stdout.decode().split("\t", 1)
        require(
            len(record) == 2 and record[0].startswith("100644 blob ") and record[1].rstrip("\n") == path,
            "scope and signature must be regular Git blobs",
        )
        object_id = record[0].split()[2]
        size = subprocess.run(
            ["git", "-C", str(consumer), "cat-file", "-s", object_id], capture_output=True, timeout=15
        )
        require(size.returncode == 0 and 0 < int(size.stdout) <= limit, "scope source exceeds size limit")
        result = subprocess.run(
            ["git", "-C", str(consumer), "cat-file", "blob", object_id], capture_output=True, timeout=15
        )
        require(result.returncode == 0, "scope source blob is unavailable")
        return result.stdout

    return blob(scope_path, 16384), blob(scope_path + ".sig", 16384)


def from_commit(consumer, source_sha, allowed_signers, expected):
    """Verify the scope and signature committed with the consumer source."""
    return verify(*committed(consumer, source_sha, SCOPE_PATH), allowed_signers, expected)


def load(allowed_signers, repository, consumer=None, source_sha=None, repository_id=None, owner_id=None):
    """Admit a repository by its signed scope alone; the signed ref is the allowed ref."""
    require(
        isinstance(repository, str)
        and re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repository)
        and repository.split("/")[1] not in {".", ".."},
        "invalid repository name",
    )
    require(consumer is not None, "consumer checkout required for signed scope")
    signed = from_commit(
        consumer,
        source_sha,
        parse_signers(allowed_signers),
        {"repository": repository, "repository_id": repository_id, "owner_id": owner_id},
    )
    return {
        "github": {"repository": repository, "allowed_ref": signed["context"]["ref"]},
        "scope": signed["scope"],
        "exports": signed["exports"],
        "signed_scope": {key: item for key, item in signed.items() if key != "scope"},
    }


def authorize(env, github, config, *, require_binding=False):
    """The sole caller/ref/scope selection path, repeated at each job boundary."""
    identity = github.run_identity(
        env,
        env["INFRA_IMPLEMENTATION_SHA"],
        env["INFRA_OPERATION"],
        workflow_repository=config.workflow_repository,
        state_repository=config.state_repository,
        config_commit=config.config_commit,
    )
    grant = load(
        config.allowed_signers,
        env["GITHUB_REPOSITORY"],
        env.get("INFRA_CONSUMER"),
        identity["source_sha"],
        identity["repository_id"],
        env["GITHUB_REPOSITORY_OWNER_ID"],
    )
    allowed = grant["github"]["allowed_ref"]
    require(
        env["GITHUB_REF"] == allowed
        or (identity["operation"] == "preview" and "refs/heads/" + env["GITHUB_BASE_REF"] == allowed),
        "execution ref is outside standing authority",
    )
    if identity["operation"] != "preview":
        current = github.get("repos/" + env["GITHUB_REPOSITORY"] + "/git/ref/" + allowed.removeprefix("refs/"))
        require(current.get("ref") == allowed, "admitted branch ref differs")
        head = current.get("object", {}).get("sha", "")
        if head != identity["source_sha"]:
            require(re.fullmatch(r"[a-f0-9]{40}", head), "admitted branch head missing")
            local = (
                subprocess.check_output(
                    ["git", "-C", env["INFRA_CONSUMER"], "rev-parse", identity["source_sha"] + ":infra"],
                    stderr=subprocess.DEVNULL,
                )
                .decode()
                .strip()
            )
            remote = github.get("repos/" + env["GITHUB_REPOSITORY"] + "/git/trees/" + head)
            require(
                any(
                    entry.get("path") == "infra" and entry.get("type") == "tree" and entry.get("sha") == local
                    for entry in remote.get("tree", [])
                ),
                "reviewed infrastructure changed on the admitted branch",
            )
    binding = digest({"identity": identity, "grant": grant, "paths": env.get("INFRA_PATHS", "")})
    expected = env.get("INFRA_AUTHORIZATION_BINDING", "")
    if require_binding:
        require(bool(expected) and binding == expected, "authorization differs from trust-gate producer")
    elif expected:
        require(binding == expected, "authorization differs from trust-gate producer")
    return identity, grant, binding
