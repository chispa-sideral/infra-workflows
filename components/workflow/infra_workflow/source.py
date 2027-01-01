"""Select reviewed source and discover the stacks the signed scope declares in it."""

import fnmatch
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

import hcl2

from infra_workflow.ansible_ad import MicrosoftAD
from infra_workflow.contracts import require, source_path
from infra_workflow.issued import issued_provider
from infra_workflow.odoo import Odoo
from infra_workflow.opentofu import OpenTofu
from infra_workflow.providers import GITHUB_PROVIDER


ROOT = "infra"
ADAPTERS = {"opentofu": OpenTofu, "ansible.microsoft.ad": MicrosoftAD, "odoo": Odoo}


def discover(root, stacks):
    """The declared stacks, in order, each validated by its adapter and with the providers it may log in to."""
    root = Path(root)
    found = []
    for stack in stacks:
        require(stack["adapter"] in ADAPTERS, "scope stack adapter is not supported by this workflow release")
        native = ADAPTERS[stack["adapter"]].discover(source_path(root, stack["path"], directory=True))
        signed = stack.get("providers")
        if native is not None:
            require(
                signed is None or set(signed) <= set(native),
                f"stack {stack['id']} declares providers its source does not use",
            )
        providers = (native if signed is None else signed) or []
        login = issued_provider(stack)
        require(
            login is None or login in providers,
            f"stack {stack['id']} declares permissions for {login}, which is not among its providers",
        )
        require(
            "tenant" not in stack or GITHUB_PROVIDER not in providers,
            f"stack {stack['id']} acts on another tenant, so it cannot use {GITHUB_PROVIDER}; "
            "leave it out of the stack's providers",
        )
        # With the fields the signed scope holds for this stack alone, so that the review covers them.
        found.append(stack | {"providers": sorted(providers)})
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
    body = git(root, "show", revision + ":" + name).decode()
    if name.endswith(".json"):
        return json.loads(body)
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
