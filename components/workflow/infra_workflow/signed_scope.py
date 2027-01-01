"""Exact-byte consumer authority, checked against executor-owned signer admission."""

import base64
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

import yaml

from .contracts import Rejected, UniqueLoader, digest, require
from .issued import ISSUED, issuer
from .providers import GITHUB_PROVIDER

NAMESPACE = "infra-workflows-scope"
# `environment` is ignored and `infrastructure_path` is always `infra`: every stack lies in that
# directory. Already-signed scopes carry both, so both stay required fields.
FIELDS = {"schema_version", "repository", "repository_id", "owner_id", "ref", "environment", "infrastructure_path"}
OPTIONAL_FIELDS = {"exports", "reviewer", "reviewers", "grants", "stacks"}
EXPORT_NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,127}")
REVIEWER_ADAPTERS = {"claude", "codex"}
MODEL_PATTERN = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
SCOPE_PATH = "infra/scope.md"
SCOPE_DOCUMENT = re.compile(r"---\r?\n(.*?)\r?\n---\r?\n(.+)", re.DOTALL)
PROSE_LIMIT = 6144
# `stacks` names what a run executes, in order. A stack's ID also names its state, inputs and outputs.
STACK_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
STACK_ADAPTER = re.compile(r"[a-z][a-z0-9.-]{0,63}")
STACK_PATH = re.compile(r"infra(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,8}")
PROVIDER_KEY = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}")
# Fields of every stack. Any other field belongs to the issuer that serves the stack.
STACK_FIELDS = {"id", "adapter", "path"}
OPTIONAL_STACK_FIELDS = {"providers", "tenant"}
OWNER_ID = re.compile(r"[1-9][0-9]{0,19}")
# `grants` lets named jobs of other repositories ask the broker for a token of this one. The
# workflow only validates the field; the broker reads and enforces it (docs/broker.md).
GRANT_FIELDS = {
    "caller_owner_id",
    "caller_repository_id",
    "refs",
    "events",
    "workflows",
    "runner_environment",
    "permissions",
}
GRANT_REF = re.compile(r"refs/(?:heads|tags|pull)/[A-Za-z0-9][A-Za-z0-9._/-]{0,254}")
GRANT_WORKFLOW = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@(.+)")
GRANT_EVENT = re.compile(r"[a-z_]{1,64}")
GRANT_RUNNER_ENVIRONMENTS = {"github-hosted", "self-hosted"}
# An allowlist, with the levels GitHub has for each: `workflows` has no `read`. Never `administration`
# or `secrets`, nor an organization-level permission.
GRANT_PERMISSIONS = {"contents": {"read", "write"}, "packages": {"read", "write"}, "workflows": {"write"}}


class Respelled(int):
    """An integer not written in plain decimal: YAML 1.1 reads `034` as 28 and `1:30` as 90.

    A field that a signer reads as a number refuses it by its type.
    """


class ScopeLoader(UniqueLoader):
    pass


def integer(loader, node):
    value = loader.construct_yaml_int(node)
    return value if node.value == str(value) else Respelled(value)


ScopeLoader.add_constructor("tag:yaml.org,2002:int", integer)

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


def check_tenant(stack, owner_id):
    """Hold a stack's `tenant` to its rules, and drop one that names the scope's own.

    A stack that still names a tenant acts on another one. It runs on the login that tenant's issuer
    gives it, and beside no credential of its own tenant.
    """
    if "tenant" not in stack:
        return
    require(
        isinstance(stack["tenant"], str) and bool(OWNER_ID.fullmatch(stack["tenant"])),
        "invalid scope stack tenant; give the numeric owner ID as a string",
    )
    if stack["tenant"] == owner_id:
        del stack["tenant"]
        return
    require(
        issuer(stack) is not None and "runtime_keys" not in stack and GITHUB_PROVIDER not in stack.get("providers", []),
        "a stack of another tenant needs a login the broker issues, and no runtime_keys or integrations/github; see "
        "https://github.com/chispa-sideral/infra-workflows/blob/main/docs/usage.md#stacks-of-another-tenant",
    )


def parse_stacks(stacks, owner_id):
    """Validate `stacks` frontmatter. Whether an adapter exists is decided at discovery, not here."""
    require(isinstance(stacks, list) and 1 <= len(stacks) <= 16, "expected 1 to 16 scope stacks")
    for stack in stacks:
        require(
            isinstance(stack, dict) and STACK_FIELDS <= set(stack),
            "invalid scope stack fields",
        )
        for name, pattern in (("id", STACK_ID), ("adapter", STACK_ADAPTER), ("path", STACK_PATH)):
            require(isinstance(stack[name], str) and pattern.fullmatch(stack[name]), f"invalid scope stack {name}")
        require(
            "providers" not in stack or _distinct_strings(stack["providers"], PROVIDER_KEY.fullmatch),
            "invalid scope stack providers; list distinct lowercase namespace/name keys",
        )
        own = {name: value for name, value in stack.items() if name not in STACK_FIELDS | OPTIONAL_STACK_FIELDS}
        name = issuer(stack)
        require(
            ISSUED[name].valid_fields(own) if name else not own,
            "invalid scope stack fields for its adapter; see "
            "https://github.com/chispa-sideral/infra-workflows/blob/main/docs/usage.md#stacks",
        )
        check_tenant(stack, owner_id)
    for name in ("id", "path"):
        require(len({stack[name] for stack in stacks}) == len(stacks), f"duplicate scope stack {name}")
    return stacks


def check_runtime_keys(header):
    """Hold the names of the `runtime_keys` of all stacks, already valid for their adapters, to `exports`."""
    names = [name for stack in header.get("stacks", []) for name in stack.get("runtime_keys", {})]
    require(len(names) == len(set(names)) <= 16, "expected at most 16 runtime keys, each name in one stack")
    require(set(names) <= set(header.get("exports", {})), "each runtime key needs an entry in scope exports")


def parse_reviewer(raw_reviewer):
    """Validate optional `reviewer` frontmatter mapping with required `adapter` and `model`."""
    require(
        isinstance(raw_reviewer, dict) and set(raw_reviewer) == {"adapter", "model"},
        "invalid scope reviewer",
    )
    adapter = raw_reviewer["adapter"]
    model = raw_reviewer["model"]
    require(isinstance(adapter, str) and adapter in REVIEWER_ADAPTERS, "unsupported scope reviewer adapter")
    require(isinstance(model, str) and bool(MODEL_PATTERN.fullmatch(model)), "invalid scope reviewer model")
    return {"adapter": adapter, "model": model}


def parse_reviewers(entries):
    require(isinstance(entries, list) and entries, "expected a nonempty reviewers list")
    seen = set()
    for entry in entries:
        require(
            isinstance(entry, str)
            and re.fullmatch(r"(claude|codex)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}:(low|medium|high)", entry),
            "invalid reviewer preference",
        )
        require(entry not in seen, "duplicate reviewer preference")
        seen.add(entry)
    return entries


def _grant_ref(ref):
    return bool(GRANT_REF.fullmatch(ref)) and all(part not in {"", ".", ".."} for part in ref.split("/"))


def _grant_workflow(workflow):
    match = GRANT_WORKFLOW.fullmatch(workflow)
    return match is not None and _grant_ref(match[1])


def _distinct_strings(value, valid):
    return (
        isinstance(value, list)
        and 1 <= len(value) <= 32
        and all(isinstance(item, str) and valid(item) for item in value)
        and len(value) == len(set(value))
    )


def parse_grants(grants):
    """Validate optional `grants` frontmatter: which jobs of other repositories may get which token."""
    require(isinstance(grants, list) and 1 <= len(grants) <= 32, "expected a nonempty grants list")
    for grant in grants:
        require(isinstance(grant, dict) and set(grant) == GRANT_FIELDS, "invalid scope grant fields")
        require(
            all(
                isinstance(grant[name], str) and re.fullmatch(r"[1-9][0-9]{0,19}", grant[name])
                for name in ("caller_owner_id", "caller_repository_id")
            ),
            "numeric grant caller owner and repository IDs required",
        )
        require(_distinct_strings(grant["refs"], _grant_ref), "invalid grant refs; list exact refs")
        require(_distinct_strings(grant["events"], GRANT_EVENT.fullmatch), "invalid grant events")
        require(
            _distinct_strings(grant["workflows"], _grant_workflow), "invalid grant workflows; list exact workflow refs"
        )
        runner = grant["runner_environment"]
        require(isinstance(runner, str) and runner in GRANT_RUNNER_ENVIRONMENTS, "invalid grant runner_environment")
        permissions = grant["permissions"]
        require(
            isinstance(permissions, dict)
            and bool(permissions)
            and all(
                isinstance(level, str) and level in GRANT_PERMISSIONS.get(name, ())
                for name, level in permissions.items()
            ),
            "unsupported grant permissions; contents and packages at read or write, workflows at write",
        )
    return grants


def document(raw, expected, required=JOB_CONTEXT):
    require(isinstance(raw, bytes) and 0 < len(raw) <= 16384, "scope exceeds review budget or is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as error:
        raise Rejected("scope must be UTF-8") from error
    match = SCOPE_DOCUMENT.fullmatch(text)
    if match is None:
        raise Rejected("scope requires YAML frontmatter and a permission document")
    try:
        header = yaml.load(match[1], Loader=ScopeLoader)
    except (yaml.YAMLError, RecursionError) as error:
        raise Rejected("invalid scope frontmatter") from error
    require(
        isinstance(header, dict)
        and isinstance(header.get("schema_version"), int)
        and type(header["schema_version"]) is not bool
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
    require(header["infrastructure_path"] == "infra", "infrastructure_path must be infra")
    if "exports" in header:
        header["exports"] = parse_exports(header["exports"])
    if "reviewer" in header:
        header["reviewer"] = parse_reviewer(header["reviewer"])
    if "reviewers" in header:
        require("reviewer" not in header, "choose reviewer or reviewers")
        header["reviewers"] = parse_reviewers(header["reviewers"])
    if "grants" in header:
        header["grants"] = parse_grants(header["grants"])
    if "stacks" in header:
        header["stacks"] = parse_stacks(header["stacks"], header["owner_id"])
        check_runtime_keys(header)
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
        "stacks": header.get("stacks"),
        "reviewer": header.get("reviewer", header.get("reviewers")),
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


def limit_prose(scope):
    """Refuse a verified scope whose prose, in bytes after the frontmatter, exceeds the limit.

    Only for the submitted commit. A base branch over the limit must still verify, or the PR that
    shortens its scope could never pass, and the broker accepts every document `document()` does.
    """
    match = SCOPE_DOCUMENT.fullmatch(scope)
    size = len(match[2].encode()) if match else 0
    require(
        size <= PROSE_LIMIT,
        f"infra/scope.md has {size} bytes of prose after the frontmatter; the limit is {PROSE_LIMIT}. "
        "Remove inventory, explanations, history and finished work. Keep limits and prohibitions. See "
        "https://github.com/chispa-sideral/infra-workflows/blob/main/CONSUMERS.md#3-write-and-sign-the-scope",
    )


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
    limit_prose(signed["scope"])
    # Like the prose limit, required of the submitted commit only: the admitted base may predate
    # `stacks`, and the broker reads scopes of repositories that only declare grants.
    require(
        signed["stacks"] is not None,
        "infra/scope.md must declare `stacks`; see "
        "https://github.com/chispa-sideral/infra-workflows/blob/main/docs/usage.md#stacks",
    )
    return {
        "github": {"repository": repository, "allowed_ref": signed["context"]["ref"]},
        "scope": signed["scope"],
        "exports": signed["exports"],
        "stacks": signed["stacks"],
        "reviewer": signed["reviewer"],
        "signed_scope": {key: item for key, item in signed.items() if key != "scope"},
    }


def _tree_entries(response, label):
    require(
        isinstance(response, dict)
        and response.get("truncated") is False
        and isinstance(response.get("tree"), list)
        and all(
            isinstance(entry, dict)
            and isinstance(entry.get("path"), str)
            and bool(entry["path"])
            and "/" not in entry["path"]
            and entry["path"] not in {".", ".."}
            for entry in response["tree"]
        ),
        f"invalid or truncated {label} tree",
    )
    paths = [entry["path"] for entry in response["tree"]]
    require(len(paths) == len(set(paths)), f"duplicate entries in {label} tree")
    return response["tree"]


def _github_blob(github, repository, entry, label):
    require(
        entry.get("mode") == "100644"
        and entry.get("type") == "blob"
        and type(entry.get("size")) is int
        and 0 < entry["size"] <= 16384
        and isinstance(entry.get("sha"), str)
        and bool(re.fullmatch(r"[a-f0-9]{40}", entry["sha"])),
        f"{label} must be a regular Git blob within size limit",
    )
    blob = github.get(f"repos/{repository}/git/blobs/{entry['sha']}")
    require(
        isinstance(blob, dict) and blob.get("encoding") == "base64" and isinstance(blob.get("content"), str),
        f"invalid {label} blob response",
    )
    try:
        raw = base64.b64decode(blob["content"].replace("\n", "").replace("\r", ""), validate=True)
    except ValueError as error:
        raise Rejected(f"invalid {label} base64 blob") from error
    require(0 < len(raw) <= 16384, f"{label} exceeds size limit")
    require(len(raw) == entry["size"], f"{label} size differs from tree entry")
    blob_oid = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    require(blob_oid == entry["sha"], f"{label} digest differs from tree entry")
    return raw


def base_scope_from_github(github, repository, base_sha, allowed_signers, expected):
    """Verify `infra/scope.md` on the admitted base branch commit, or return None on first-time onboarding."""
    require(re.fullmatch(r"[a-f0-9]{40}", base_sha or ""), "admitted branch head missing")
    root_entries = _tree_entries(github.get(f"repos/{repository}/git/trees/{base_sha}"), "admitted base")
    infra_entries = [entry for entry in root_entries if entry["path"] == "infra"]
    if not infra_entries:
        return None
    require(len(infra_entries) == 1, "ambiguous admitted base infra entry")
    infra_entry = infra_entries[0]
    require(
        infra_entry.get("mode") == "040000"
        and infra_entry.get("type") == "tree"
        and isinstance(infra_entry.get("sha"), str)
        and bool(re.fullmatch(r"[a-f0-9]{40}", infra_entry["sha"])),
        "admitted base infra entry must be a directory tree",
    )
    sub_entries = _tree_entries(github.get(f"repos/{repository}/git/trees/{infra_entry['sha']}"), "admitted base infra")
    scope_matches = [entry for entry in sub_entries if entry["path"] == "scope.md"]
    sig_matches = [entry for entry in sub_entries if entry["path"] == "scope.md.sig"]
    if not scope_matches and not sig_matches:
        return None
    require(
        len(scope_matches) == 1 and len(sig_matches) == 1,
        "admitted base scope and signature must both be present",
    )
    raw = _github_blob(github, repository, scope_matches[0], "admitted base scope")
    sig = _github_blob(github, repository, sig_matches[0], "admitted base scope signature")
    return verify(raw, sig, parse_signers(allowed_signers), expected)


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
    current = github.get("repos/" + env["GITHUB_REPOSITORY"] + "/git/ref/" + allowed.removeprefix("refs/"))
    require(isinstance(current, dict) and current.get("ref") == allowed, "admitted branch ref differs")
    head = current.get("object", {}).get("sha", "") if isinstance(current.get("object"), dict) else ""
    if identity["operation"] == "preview":
        require(re.fullmatch(r"[a-f0-9]{40}", head), "admitted branch head missing")
        base_signed = base_scope_from_github(
            github,
            env["GITHUB_REPOSITORY"],
            head,
            config.allowed_signers,
            {
                "repository": env["GITHUB_REPOSITORY"],
                "repository_id": identity["repository_id"],
                "owner_id": env["GITHUB_REPOSITORY_OWNER_ID"],
                "ref": allowed,
            },
        )
        grant["effective_reviewer"] = base_signed["reviewer"] if base_signed is not None else None
    else:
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
        grant["effective_reviewer"] = grant["reviewer"]
    binding = digest({"identity": identity, "grant": grant, "paths": env.get("INFRA_PATHS", "")})
    expected = env.get("INFRA_AUTHORIZATION_BINDING", "")
    if require_binding:
        require(bool(expected) and binding == expected, "authorization differs from trust-gate producer")
    elif expected:
        require(binding == expected, "authorization differs from trust-gate producer")
    return identity, grant, binding
