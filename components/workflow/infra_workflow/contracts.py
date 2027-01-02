"""Shared parsing, source identity and native-preview primitives."""

import hashlib
import json
from pathlib import Path
import re

import yaml


class Rejected(ValueError):
    pass


class Superseded(Rejected):
    """The open pull request's head moved past this run's commit: refused, but not a failure to report."""


def require(condition, message):
    if not condition:
        raise Rejected(message)


def unique_object(pairs):
    """A JSON object without a repeated name, of which Python would keep only the last."""
    require(len({name for name, _ in pairs}) == len(pairs), "duplicate JSON name")
    return dict(pairs)


class UniqueLoader(yaml.SafeLoader):
    # YAML 1.2 booleans: GitHub's `on` key must remain a string.
    yaml_implicit_resolvers = {
        key: [(tag, regex) for tag, regex in rules if tag != "tag:yaml.org,2002:bool"]
        for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


UniqueLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))


def mapping(loader, node):
    result = {}
    for key, value in node.value:
        name = loader.construct_object(key)
        require(isinstance(name, str) and name not in result, "duplicate/non-string YAML key")
        result[name] = loader.construct_object(value)
    return result


UniqueLoader.add_constructor(UniqueLoader.DEFAULT_MAPPING_TAG, mapping)


def encoded(value):
    """Canonical JSON bytes; `digest` hashes the same form."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha256(encoded(value))


def source_path(root, value, directory=False):
    require(isinstance(value, str) and not Path(value).is_absolute(), "path must be relative")
    target = (root / value).resolve()
    require(target.is_relative_to(root.resolve()) and target != root.resolve(), "path escapes checkout")
    require(target.is_dir() if directory else target.is_file(), "source path missing")
    # Symlinked inputs undermine fixed-source review even when the destination is inside root.
    require(
        not any(p.is_symlink() for p in [root / value, *(root / value).parents] if p != root), "symlinked source path"
    )
    return target


def classify_plan(exit_code, plan):
    require(exit_code in {0, 2}, "preview failed")
    if not (
        isinstance(plan, dict)
        and plan.get("errored") is False
        and plan.get("format_version") == "1.2"
        and "planned_values" in plan
        and "configuration" in plan
    ):
        raise Rejected("preview incomplete: missing/unsupported status")
    if plan.get("deferred_changes") or plan.get("complete", True) is not True:
        raise Rejected("preview incomplete or deferred")
    changes = any(
        (
            r.get("change", {}).get("actions", ["unknown"]) != ["no-op"]
            or r.get("change", {}).get("importing") is not None
            or "previous_address" in r
        )
        for r in plan.get("resource_changes", [])
    )
    changes = changes or any(
        r.get("actions", ["unknown"]) != ["no-op"] for r in plan.get("output_changes", {}).values()
    )
    require((exit_code == 2) == bool(changes), "preview status disagrees with detailed exit code")
    return "changes" if changes else "no_changes"
