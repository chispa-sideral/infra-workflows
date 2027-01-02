"""Select reviewed source and discover the stacks the signed scope declares in it."""

import fnmatch
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

import hcl2

from infra_workflow.ansible_ad import MicrosoftAD
from infra_workflow.contracts import require, source_path
from infra_workflow.issued import LOGINS, PROVIDER_ADAPTER
from infra_workflow.odoo import Odoo
from infra_workflow.opentofu import OpenTofu


ROOT = "infra"
ADAPTERS = {"opentofu": OpenTofu, "ansible.microsoft.ad": MicrosoftAD, "odoo": Odoo}


def merged(pairs):
    """A JSON object in which a repeated name keeps every value, as OpenTofu does, and not only the last."""
    result = {}
    for name, value in pairs:
        result[name] = [*blocks(result[name]), *blocks(value)] if name in result else value
    return result


def unescaped(text):
    """Text with the `\\u` and `\\U` escapes of ASCII characters replaced, in which HCL and JSON could spell a name."""
    escape = r"\\(?:u00|U000000)([0-7][0-9A-Fa-f])"
    return re.sub(escape, lambda match: chr(int(match[1], 16)), text)


def loaded_files(directory):
    """The configuration and the variable files OpenTofu loads from a root by itself."""
    names = {path.name for path in directory.iterdir() if path.is_file()}
    configuration = {
        name
        for name in names
        if name.endswith((".tf", ".tf.json", ".tofu", ".tofu.json"))
        and not name.startswith(".")
        # `x.tofu` takes the place of `x.tf`.
        and re.sub(r"\.tf((?:\.json)?)$", r".tofu\1", name) not in names - {name}
    }
    variables = {
        name
        for name in names
        if name in {"terraform.tfvars", "terraform.tfvars.json"} or name.endswith((".auto.tfvars", ".auto.tfvars.json"))
    }
    return [[directory / name for name in sorted(found)] for found in (configuration, variables)]


def blocks(value):
    """Each object of a JSON or HCL value that may be one or a list of them."""
    return value if isinstance(value, list) else [value]


def tenants(directory, prefix):
    """The owner IDs of the variables `<prefix><owner ID>` a root declares, each one ephemeral and sensitive.

    An override file or a second spelling of a name could take `ephemeral` away again, so a name has one
    declaration, and no variable file, which would win over the environment, mentions it. Where this parser and
    OpenTofu's read a file differently, the adapter still holds the plan to what OpenTofu read.
    """
    configuration, variables = loaded_files(directory)
    # Most roots declare none and are not parsed.
    if not any(prefix in unescaped(path.read_text()) for path in configuration):
        return []
    declared = {}
    for path in configuration:
        for part in blocks(parse(path.name, path.read_text(), object_pairs_hook=merged)):
            for group in blocks(part.get("variable", [])):
                for name, body in group.items():
                    declared.setdefault(unescaped(name), []).extend(blocks(body))
    found = {name: re.fullmatch(re.escape(prefix) + r"([1-9][0-9]{0,19})", name) for name in declared}
    found = {name: match[1] for name, match in found.items() if match}
    for name in found:
        (body, *others) = declared[name]
        require(
            not others
            and body.get("type") == "string"
            and body.get("ephemeral") is True
            and body.get("sensitive") is True,
            f"variable {name} needs one declaration with type = string, ephemeral = true and sensitive = true",
        )
    for path in variables:
        text = unescaped(path.read_text())
        require(
            not any(name in text for name in found),
            f"{path.name} must not mention a variable that receives another tenant's login",
        )
    return sorted(found.values(), key=int)


def tenant_logins(stack, providers, directory, owner_id):
    """The logins of other tenants a stack's own source asks for, one per variable."""
    if stack["adapter"] != PROVIDER_ADAPTER:
        return []
    logins = []
    for provider, module in LOGINS.items():
        for tenant in tenants(directory, module.TENANT_VARIABLE):
            variable = f"variable {module.TENANT_VARIABLE}{tenant} of stack {stack['id']}"
            require(provider in providers, f"{variable} needs {provider} among the stack's providers")
            require(tenant != owner_id, f"{variable} names this repository's own tenant, whose login needs no variable")
            logins.append(f"{tenant}/{provider}")
    return logins


def discover(root, stacks, owner_id=None):
    """The declared stacks, in order, each validated by its adapter and with the logins its source uses."""
    root = Path(root)
    found = []
    for stack in stacks:
        require(stack["adapter"] in ADAPTERS, "scope stack adapter is not supported by this workflow release")
        directory = source_path(root, stack["path"], directory=True)
        native = ADAPTERS[stack["adapter"]].discover(directory)
        signed = stack.get("providers")
        if native is not None:
            require(
                signed is None or set(signed) <= set(native),
                f"stack {stack['id']} declares providers its source does not use",
            )
        providers = (native if signed is None else signed) or []
        logins = tenant_logins(stack, providers, directory, owner_id)
        found.append(stack | {"providers": sorted(providers)} | ({"tenant_logins": logins} if logins else {}))
    spec = {"stacks": found}
    if (root / ROOT / "verify.py").exists():
        source_path(root, ROOT + "/verify.py")
        spec["verification"] = {"tool": "python", "file": ROOT + "/verify.py"}
    return spec


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.DEVNULL)


def patterns(value):
    result = [line.strip() for line in value.splitlines() if line.strip()]
    require(
        len(result) <= 32
        and all(
            not p.startswith(("/", "!", "-")) and ".." not in PurePosixPath(p).parts and "\\" not in p for p in result
        ),
        "dependency paths must be relative include patterns",
    )
    return result


def document(root, revision, name):
    return parse(name, git(root, "show", revision + ":" + name).decode())


def parse(name, body, **json_options):
    if name.endswith(".json"):
        return json.loads(body, **json_options)
    return hcl2.loads(
        body,
        serialization_options=hcl2.SerializationOptions(
            strip_string_quotes=True, explicit_blocks=False, with_comments=False, preserve_heredocs=False
        ),
    )


def module_sources(value):
    modules = value.get("module", [])
    if isinstance(modules, dict):
        modules = [modules]
    for group in modules:
        for module in group.values():
            source = module.get("source", "")
            require(isinstance(source, str) and "${" not in source, "module source must be literal")
            yield source


def local_module(prefix, source, files):
    require(
        source.startswith(("./", "../")), "remote module bodies cannot yet be reviewed; use repository-local modules"
    )
    parts = []
    for part in PurePosixPath(prefix + source).parts:
        if part == "..":
            require(bool(parts), "local module escapes repository")
            parts.pop()
        elif part != ".":
            parts.append(part)
    target = "/".join(parts)
    require(any(p.startswith(target + "/") for p in files), "local module source missing")
    return target


def native_files(files, directory):
    return [
        name
        for name in sorted(files)
        if str(PurePosixPath(name).parent) == (directory or ".") and name.endswith((".tf", ".tf.json"))
    ]


def closure(root, revision, stacks, extra=""):
    """Select infra, workflows, local modules and explicit additional dependencies."""
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "exact source revision required")
    files = git(root, "ls-tree", "-r", "--name-only", "-z", revision).decode().split("\0")
    files = set(filter(None, files))
    includes = ["infra/**", ".github/workflows/**", *patterns(extra)]
    selected = {p for p in files if any(fnmatch.fnmatchcase(p, pattern) for pattern in includes)}
    pending = [stack["path"] for stack in stacks if stack["adapter"] == "opentofu"]
    visited = set()
    while pending:
        directory = pending.pop()
        if directory in visited:
            continue
        visited.add(directory)
        prefix = directory + "/" if directory else ""
        selected.update(p for p in files if p.startswith(prefix))
        for name in native_files(files, directory):
            for source in module_sources(document(root, revision, name)):
                pending.append(local_module(prefix, source, files))
    return selected
