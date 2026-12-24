"""Select reviewed source and discover the consumer's one OpenTofu root."""

import fnmatch
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

import hcl2

from infra_workflow.contracts import require, source_path


ROOT = "infra"
PROVIDER = re.compile(
    r'^provider "registry\.(?:opentofu\.org|terraform\.io)/'
    r'([a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9_-]*)"',
    re.MULTILINE | re.IGNORECASE | re.ASCII,
)


def discover(root):
    root = Path(root)
    directory = source_path(root, ROOT, directory=True)
    require(
        any(p.is_file() for p in directory.glob("*.tf")) or any(p.is_file() for p in directory.glob("*.tf.json")),
        ROOT + "/ must retain a native OpenTofu root, including after resource removal",
    )
    spec = {"stacks": [{"id": "default", "tool": "opentofu", "directory": ROOT}]}
    lock = directory / ".terraform.lock.hcl"
    if lock.is_file():
        locked = source_path(root, ROOT + "/.terraform.lock.hcl").read_text()
        providers = sorted({address.lower() for address in PROVIDER.findall(locked)})
        if providers:
            spec["providers"] = providers
    if (directory / "verify.py").exists():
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


def closure(root, revision, extra=""):
    """Select infra, workflows, local modules and explicit additional dependencies."""
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "exact source revision required")
    files = git(root, "ls-tree", "-r", "--name-only", "-z", revision).decode().split("\0")
    files = set(filter(None, files))
    includes = ["infra/**", ".github/workflows/**", *patterns(extra)]
    selected = {p for p in files if any(fnmatch.fnmatchcase(p, pattern) for pattern in includes)}
    pending, visited = [ROOT], set()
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
