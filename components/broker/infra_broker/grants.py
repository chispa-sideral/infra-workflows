"""A repository's signed `infra/scope.md`: verified, parsed, and read for its grants or its stacks.

Every rule here mirrors the workflow's `signed_scope`. The two components share no code, so the
contract suite runs one corpus of documents through both and requires the same verdict: a
document the workflow refuses grants nothing and has nothing issued for it.
"""

from pathlib import Path
import re
import subprocess
import tempfile

import yaml

from .issuers import ISSUERS
from .legacy_scope import valid_legacy_fields
from .transport import Denied

NAMESPACE = "infra-workflows-scope"
# Schema 4 is closed: these fields and those of a stack below, whatever provider or adapter a stack uses.
FIELDS = {"schema_version", "repository", "repository_id", "owner_id", "ref"}
OPTIONAL_FIELDS = {"stacks", "exports", "grants"}
# What schemas 1 to 3 have besides. Signed scopes still carry these until every repository has moved.
LEGACY_SCHEMAS = {1, 2, 3}
LEGACY_FIELDS = {"environment", "infrastructure_path"}
LEGACY_OPTIONAL_FIELDS = {"reviewer", "reviewers"}
IDENTITY = {"repository", "repository_id", "owner_id"}
ID = re.compile(r"[1-9][0-9]{0,19}")
# Bytes, not text: ssh-keygen treats fewer characters as whitespace than Python does.
SIGNER_LINE = re.compile(
    rb"(#[\x20-\x7e\t]*)?|[\x21\x22\x24-\x7e][\x21-\x7e]* namespaces=\"infra-workflows-scope\" "
    rb"(ssh-[a-z0-9-]+|sk-[a-z0-9@.-]+|ecdsa-[a-z0-9-]+) [A-Za-z0-9+/=]+( [\x20-\x7e]*)?"
)
EXPORT_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,127}")
AGE_RECIPIENT = re.compile(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}")
REVIEWER_ADAPTERS = {"claude", "codex"}
MODEL = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
REVIEWER_PREFERENCE = re.compile(r"(claude|codex)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}:(low|medium|high)")
# Which infrastructure stacks the repository declares. The broker only holds the document to the
# workflow's rules; whether a stack's adapter exists is the workflow's to decide.
STACK_FIELDS = {"id", "adapter", "path"}
OPTIONAL_STACK_FIELDS = {"providers"}
STACK_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
STACK_ADAPTER = re.compile(r"[a-z][a-z0-9.-]{0,63}")
STACK_PATH = re.compile(r"infra(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,8}")
PROVIDER_KEY = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}/[a-z0-9][a-z0-9._-]{0,63}")
RUNTIME_KEY_LIMIT = 16
# The adapter whose stacks get logins by provider.
PROVIDER_ADAPTER = "opentofu"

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
RUNNER_ENVIRONMENTS = {"github-hosted", "self-hosted"}
# The only permissions a grant may release, each for the one target repository, with the levels GitHub
# has for it: `workflows` has no `read`. An allowlist: it never admits `administration` or `secrets`,
# nor any organization-level permission.
PERMISSIONS = {"contents": {"read", "write"}, "packages": {"read", "write"}, "workflows": {"write"}}


def need(condition, reason):
    if not condition:
        raise Denied(403, reason)


class UniqueLoader(yaml.SafeLoader):
    # YAML 1.2 booleans, as the workflow reads the same document.
    yaml_implicit_resolvers = {
        key: [(tag, regex) for tag, regex in rules if tag != "tag:yaml.org,2002:bool"]
        for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


UniqueLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))


def mapping(loader, node):
    result = {}
    for key, value in node.value:
        name = loader.construct_object(key)
        need(isinstance(name, str) and name not in result, "scope")
        result[name] = loader.construct_object(value)
    return result


class Respelled(int):
    """An integer not written in plain decimal: YAML 1.1 reads `034` as 28 and `1:30` as 90.

    A field that a signer reads as a number refuses it by its type.
    """


def integer(loader, node):
    value = loader.construct_yaml_int(node)
    return value if node.value == str(value) else Respelled(value)


UniqueLoader.add_constructor(UniqueLoader.DEFAULT_MAPPING_TAG, mapping)
UniqueLoader.add_constructor("tag:yaml.org,2002:int", integer)


def signers(data):
    """Validated `config/allowed_signers` bytes: plain keys limited to the scope namespace."""
    need(isinstance(data, bytes) and 0 < len(data) <= 65536, "signers")
    lines = data.removesuffix(b"\n").split(b"\n")
    need(all(SIGNER_LINE.fullmatch(line) for line in lines), "signers")
    need(any(line and not line.startswith(b"#") for line in lines), "signers")
    return data if data.endswith(b"\n") else data + b"\n"


def signed(raw, signature, allowed_signers):
    """Require an admitted signer's signature over exactly `raw`, before anything parses it."""
    need(isinstance(raw, bytes) and 0 < len(raw) <= 16384, "scope")
    authenticate(raw, signature, allowed_signers)


def endorsed(raw, signature, allowed_signers, owner_id):
    """Require an admitted signer's signature over the scope `raw` as an endorsement by the tenant `owner_id`.

    No field of a scope names another tenant, so what is signed does. A scope's own signature, or an
    endorsement by someone else, is therefore never one, also when both tenants admit the same key.
    """
    need(isinstance(raw, bytes) and 0 < len(raw) <= 16384, "scope")
    authenticate(f"infra-workflows endorsement {owner_id}\n".encode() + raw, signature, allowed_signers)


def authenticate(message, signature, allowed_signers):
    need(isinstance(signature, bytes) and 0 < len(signature) <= 16384, "signature")
    with tempfile.TemporaryDirectory(prefix="infra-scope-") as area:
        admitted, detached = Path(area) / "allowed_signers", Path(area) / "scope.sig"
        admitted.write_bytes(allowed_signers)
        detached.write_bytes(signature)
        found = subprocess.run(
            ["ssh-keygen", "-Y", "find-principals", "-f", str(admitted), "-s", str(detached)],
            capture_output=True,
            timeout=15,
        )
        need(found.returncode == 0, "signature")
        principals = found.stdout.decode("utf-8", "replace").splitlines()
        need(0 < len(principals) <= 32, "signature")
        need(
            any(
                subprocess.run(
                    ["ssh-keygen", "-Y", "verify", "-f", str(admitted), "-I", principal]
                    + ["-n", NAMESPACE, "-s", str(detached)],
                    input=message,
                    capture_output=True,
                    timeout=15,
                ).returncode
                == 0
                for principal in principals
            ),
            "signature",
        )


def strings(value, valid, limit=32):
    """A nonempty list of at most `limit` distinct strings that each satisfy `valid`."""
    return (
        isinstance(value, list)
        and 1 <= len(value) <= limit
        and all(isinstance(item, str) and valid(item) for item in value)
        and len(value) == len(set(value))
    )


def valid_ref(ref):
    return bool(GRANT_REF.fullmatch(ref)) and all(part not in {"", ".", ".."} for part in ref.split("/"))


def valid_workflow(workflow):
    match = GRANT_WORKFLOW.fullmatch(workflow)
    return match is not None and valid_ref(match[1])


def valid_permissions(permissions):
    return (
        isinstance(permissions, dict)
        and bool(permissions)
        and all(isinstance(level, str) and level in PERMISSIONS.get(name, ()) for name, level in permissions.items())
    )


def valid_grant(grant):
    return (
        isinstance(grant, dict)
        and set(grant) == GRANT_FIELDS
        and all(
            isinstance(grant[name], str) and ID.fullmatch(grant[name])
            for name in ("caller_owner_id", "caller_repository_id")
        )
        and strings(grant["refs"], valid_ref)
        and strings(grant["events"], GRANT_EVENT.fullmatch)
        and strings(grant["workflows"], valid_workflow)
        and isinstance(grant["runner_environment"], str)
        and grant["runner_environment"] in RUNNER_ENVIRONMENTS
        and valid_permissions(grant["permissions"])
    )


def valid_stack(stack, legacy):
    if not (
        isinstance(stack, dict)
        and STACK_FIELDS <= set(stack)
        and all(
            isinstance(stack[name], str) and bool(pattern.fullmatch(stack[name]))
            for name, pattern in (("id", STACK_ID), ("adapter", STACK_ADAPTER), ("path", STACK_PATH))
        )
        and ("providers" not in stack or strings(stack["providers"], PROVIDER_KEY.fullmatch))
    ):
        return False
    other = {name: value for name, value in stack.items() if name not in STACK_FIELDS | OPTIONAL_STACK_FIELDS}
    return valid_legacy_fields(stack["adapter"], other) if legacy else not other


def valid_stacks(stacks, legacy):
    return (
        isinstance(stacks, list)
        and 1 <= len(stacks) <= 16
        and all(valid_stack(stack, legacy) for stack in stacks)
        and all(len({stack[name] for stack in stacks}) == len(stacks) for name in ("id", "path"))
    )


def valid_runtime_keys(header):
    """Each name once in the whole scope and with an entry in `exports`; few enough to name in one request."""
    names = [name for stack in header.get("stacks", []) for name in stack.get("runtime_keys", {})]
    return len(names) == len(set(names)) <= RUNTIME_KEY_LIMIT and set(names) <= set(header.get("exports", {}))


def valid_exports(exports):
    return (
        isinstance(exports, dict)
        and len(exports) <= 64
        and all(
            isinstance(name, str)
            and EXPORT_NAME.fullmatch(name)
            and (recipients is None or recipients == [] or strings(recipients, AGE_RECIPIENT.fullmatch, 64))
            for name, recipients in exports.items()
        )
    )


def valid_reviewer(reviewer):
    return (
        isinstance(reviewer, dict)
        and set(reviewer) == {"adapter", "model"}
        and isinstance(reviewer["adapter"], str)
        and reviewer["adapter"] in REVIEWER_ADAPTERS
        and isinstance(reviewer["model"], str)
        and bool(MODEL.fullmatch(reviewer["model"]))
    )


def frontmatter(raw):
    """The YAML header and the prose of a scope document."""
    need(isinstance(raw, bytes) and 0 < len(raw) <= 16384, "scope")
    try:
        match = re.fullmatch(r"---\r?\n(.*?)\r?\n---\r?\n(.+)", raw.decode("utf-8"), re.DOTALL)
        header = yaml.load(match[1], Loader=UniqueLoader) if match else None
    except (yaml.YAMLError, ValueError, RecursionError):
        raise Denied(403, "scope") from None
    if match is None or not isinstance(header, dict):
        raise Denied(403, "scope")
    return header, match[2]


def document(raw, expected):
    """The frontmatter of a scope document the workflow would accept for `expected`."""
    header, prose = frontmatter(raw)
    version = header.get("schema_version")
    need(isinstance(version, int) and type(version) is not bool and version in LEGACY_SCHEMAS | {4}, "scope")
    legacy = version in LEGACY_SCHEMAS
    required = FIELDS | LEGACY_FIELDS if legacy else FIELDS
    optional = OPTIONAL_FIELDS | LEGACY_OPTIONAL_FIELDS if legacy else OPTIONAL_FIELDS
    need(required <= set(header) <= required | optional, "scope")
    need(
        IDENTITY <= set(expected) <= IDENTITY | {"ref"}
        and all(isinstance(value, str) and value and value == header.get(name) for name, value in expected.items()),
        "context",
    )
    ref = header["ref"]
    need(
        bool(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", header["repository"]))
        and header["repository"].split("/")[1] not in {".", ".."}
        and all(ID.fullmatch(header[name]) for name in ("repository_id", "owner_id"))
        and isinstance(ref, str)
        and bool(re.fullmatch(r"refs/heads/[A-Za-z0-9][A-Za-z0-9._/-]*", ref))
        and all(part not in {"", ".", ".."} for part in ref.split("/"))
        and not ref.endswith(".lock")
        and isinstance(header.get("environment", ""), str)
        and header.get("infrastructure_path", "infra") == "infra"
        and ("exports" not in header or valid_exports(header["exports"]))
        and ("stacks" not in header or valid_stacks(header["stacks"], legacy))
        and valid_runtime_keys(header)
        and ("reviewer" not in header or valid_reviewer(header["reviewer"]))
        and ("reviewers" not in header or "reviewer" not in header)
        and ("reviewers" not in header or strings(header["reviewers"], REVIEWER_PREFERENCE.fullmatch, 1 << 14))
        and bool(prose.strip()),
        "scope",
    )
    declared = header.get("grants", [])
    need(
        "grants" not in header
        or (isinstance(declared, list) and 1 <= len(declared) <= 32 and all(valid_grant(grant) for grant in declared)),
        "invalid_grants",
    )
    return header


def scope(files, allowed_signers, expected):
    """The verified frontmatter of the `(scope, signature)` pair read from a branch head."""
    raw, signature = files
    signed(raw, signature, allowed_signers)
    return document(raw, expected)


def issuable(header):
    """The stacks whose adapter an issuer serves, by that adapter."""
    stacks: dict[str, list] = {}
    for stack in header.get("stacks", []):
        if hasattr(ISSUERS.get(stack["adapter"]), "issue"):
            stacks.setdefault(stack["adapter"], []).append(stack)
    need(stacks, "scope")
    return stacks


def can_use(header, provider):
    """Whether a stack of this scope may log in to `provider`; only its source says whether it does."""
    return any(
        stack["adapter"] == PROVIDER_ADAPTER and provider in stack.get("providers", [provider])
        for stack in header.get("stacks", [])
    )


def runtime_users(header):
    """The user of each declared runtime key, by adapter and name."""
    users: dict[str, dict] = {}
    for stack in header.get("stacks", []):
        users.setdefault(stack["adapter"], {}).update(stack.get("runtime_keys", {}))
    return users


def covers(grant, claims, permissions):
    """Whether this one grant admits the verified job for every requested permission."""
    return (
        grant["caller_owner_id"] == claims["repository_owner_id"]
        and grant["caller_repository_id"] == claims["repository_id"]
        and claims["ref"] in grant["refs"]
        and claims["event_name"] in grant["events"]
        and claims["workflow_ref"] in grant["workflows"]
        and claims["runner_environment"] == grant["runner_environment"]
        and all(grant["permissions"].get(name) in {level, "write"} for name, level in permissions.items())
    )
