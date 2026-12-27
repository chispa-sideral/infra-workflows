"""Translate between native OpenTofu state and its selectively encrypted Git form."""

from hashlib import sha256
import json
import subprocess

import simplejson

from .contracts import require


def load(data):
    return simplejson.loads(data, use_decimal=True)


def encode(value):
    return simplejson.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False).encode()


def instance_key(module, resource, index, deposed):
    return (module, resource["mode"], resource["type"], resource["name"], encode(index), deposed)


def marks(module):
    for resource in module.get("resources", []):
        key = instance_key(module.get("address", ""), resource, resource.get("index"), resource.get("deposed_key"))
        yield key, (resource.get("sensitive_values", {}), resource.get("values", {}))
    for child in module.get("child_modules", []):
        yield from marks(child)


def selected_paths(mask, value, rendered, path):
    if mask is True:
        yield path
        return
    require(isinstance(mask, (bool, dict, list)), "invalid OpenTofu sensitivity marker")
    if not mask:
        return
    if isinstance(value, dict) and set(value) == {"type", "value"} and value["value"] == rendered:
        # The state view unwraps cty dynamic values, for example terraform_data.input.
        yield from selected_paths(mask, value["value"], rendered, [*path, "value"])
    elif isinstance(mask, dict):
        for key, child in mask.items():
            if child:
                yield from selected_paths(child, value[key], rendered[key], [*path, key])
    else:
        require(
            len(mask) == len(value) == len(rendered) and value == rendered,
            "state list sensitivity does not match the native snapshot",
        )
        for index, child in enumerate(mask):
            yield from selected_paths(child, value[index], rendered[index], [*path, index])


def sensitive_paths(state, view):
    """Use OpenTofu's state view for marking and retain the original native state."""
    masks = dict(marks(view.get("values", {}).get("root_module", {})))

    for name, output in state.get("outputs", {}).items():
        if output.get("sensitive", False):
            yield ["outputs", name, "value"]
    for resource_index, resource in enumerate(state.get("resources", [])):
        for instance_index, instance in enumerate(resource["instances"]):
            path = ["resources", resource_index, "instances", instance_index]
            key = instance_key(resource.get("module", ""), resource, instance.get("index_key"), instance.get("deposed"))
            require(key in masks, "state instance is absent from the OpenTofu view")
            for field in ("private", "sensitive_attributes"):
                if instance.get(field):
                    yield [*path, field]
            mask, rendered = masks.pop(key)
            if "attributes" in instance:
                yield from selected_paths(mask, instance["attributes"], rendered, [*path, "attributes"])
            elif "attributes_flat" in instance:
                yield [*path, "attributes_flat"]
    require(not masks, "OpenTofu view contains an unmatched state instance")


def slot(state, path):
    require(isinstance(path, list) and bool(path), "invalid encrypted state path")
    current = state
    for key in path[:-1]:
        current = current[key]
    return current, path[-1]


def sops(executable, operation, data, options, identity=""):
    argv = [
        str(executable),
        "--config",
        "/dev/null",
        operation,
        *options,
        "--input-type",
        "json",
        "--output-type",
        "json",
        "/dev/stdin",
    ]
    result = subprocess.run(argv, input=encode(data), capture_output=True, timeout=60, env={"SOPS_AGE_KEY": identity})
    require(result.returncode == 0, f"SOPS state {operation} failed")
    return load(result.stdout)


def recipients(values):
    from .runtime import AGE_RECIPIENT_PATTERN, require_classic_recipients

    require_classic_recipients(values)
    require(
        1 <= len(values) <= 3
        and all(isinstance(key, str) and AGE_RECIPIENT_PATTERN.fullmatch(key) for key in values)
        and len(values) == len(set(values)),
        "one to three distinct age recipients are required",
    )
    return values


def encrypt_state(executable, raw, view, age_recipients):
    state = load(raw)
    require(
        state.get("version") == 4 and "sops" not in state and "encrypted_paths" not in state,
        "native OpenTofu state v4 is required",
    )
    recipients(age_recipients)
    return seal(executable, state, list(sensitive_paths(state, view)), age_recipients)


def seal(executable, state, paths, age_recipients):
    """Encrypt the values at `paths` of a native state, which this modifies, and record them in the envelope."""
    values = {}
    for path in paths:
        container, key = slot(state, path)
        values[json.dumps(path)] = encode(container[key]).decode()
        container[key] = None
    # SOPS authenticates the values and the digest of the readable portion.
    projection = {"values": values, "digest": sha256(encode(state)).hexdigest()}
    encrypted = sops(executable, "encrypt", projection, ["--age", ",".join(age_recipients), "--encrypted-regex", ".*"])
    for path in paths:
        container, key = slot(state, path)
        container[key] = encrypted["values"][json.dumps(path)]
    metadata = encrypted["sops"] | {"state_digest": encrypted["digest"]}
    require({entry["recipient"] for entry in metadata["age"]} == set(age_recipients), "SOPS recipients differ")
    return (
        simplejson.dumps(
            state | {"encrypted_paths": paths, "sops": metadata}, indent=2, sort_keys=True, ensure_ascii=True
        )
        + "\n"
    ).encode()


def export_recipients(values):
    from .runtime import AGE_RECIPIENT_PATTERN

    require(
        isinstance(values, (list, tuple))
        and 1 <= len(values) <= 65
        and all(isinstance(key, str) and AGE_RECIPIENT_PATTERN.fullmatch(key) for key in values)
        and len(values) == len(set(values)),
        "one to sixty-five distinct age recipients are required",
    )
    return list(values)


def encrypt_output(executable, value, age_recipients):
    """Encrypt an exported OpenTofu output value as a SOPS binary-input JSON document."""
    from . import sops as sops_bin

    targets = export_recipients(age_recipients)
    encrypted = load(sops_bin.encrypt_recovery(executable, encode(value), targets))
    metadata = encrypted.get("sops")
    require(
        isinstance(metadata, dict)
        and isinstance(metadata.get("age"), list)
        and {entry.get("recipient") for entry in metadata["age"] if isinstance(entry, dict)} == set(targets),
        "SOPS export recipients differ",
    )
    return (simplejson.dumps(encrypted, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def sops_recipients(ciphertext):
    """Return the set of age recipients recorded in SOPS metadata, or None if malformed."""
    try:
        document = load(ciphertext)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    metadata = document.get("sops")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("age"), list):
        return None
    result = set()
    for entry in metadata["age"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("recipient"), str):
            return None
        result.add(entry["recipient"])
    return result or None


def decrypt_state(executable, ciphertext, identity):
    state = load(ciphertext)
    paths, metadata = state.pop("encrypted_paths"), state.pop("sops")
    require(state.get("version") == 4 and isinstance(paths, list), "invalid encrypted state format")
    values = {}
    for path in paths:
        container, key = slot(state, path)
        value = container[key]
        require(
            isinstance(value, str) and value.startswith("ENC[") and json.dumps(path) not in values,
            "encrypted state value missing or duplicated",
        )
        values[json.dumps(path)] = value
        container[key] = None
    # The digest ciphertext is kept in SOPS metadata for a single state document.
    digest = metadata.pop("state_digest")
    plain = sops(executable, "decrypt", {"values": values, "digest": digest, "sops": metadata}, [], identity)
    require(
        plain["digest"] == sha256(encode(state)).hexdigest(), "readable state data differs from the encrypted record"
    )
    for path in paths:
        container, key = slot(state, path)
        container[key] = load(plain["values"][json.dumps(path)])
    return encode(state) + b"\n"


def reencrypt_state(executable, ciphertext, identity, age_recipients, new_identity=None):
    """Encrypt a snapshot for other recipients: its own encrypted paths, or all of one that is encrypted whole.

    `new_identity` proves the result: it must decrypt it to the same native state.
    """
    from . import sops as sops_bin

    recipients(age_recipients)
    document = load(ciphertext)
    # What `encrypt_recovery` writes: the state of a tool without its own encryption.
    whole = isinstance(document, dict) and set(document) == {"data", "sops"}
    decrypt = sops_bin.decrypt_recovery if whole else decrypt_state
    raw = decrypt(executable, ciphertext, identity)
    if whole:
        encrypted = sops_bin.encrypt_recovery(executable, raw, age_recipients)
        require(sops_recipients(encrypted) == set(age_recipients), "SOPS recipients differ")
    else:
        encrypted = seal(executable, load(raw), document["encrypted_paths"], age_recipients)
    if new_identity is not None:
        require(decrypt(executable, encrypted, new_identity) == raw, "re-encrypted state differs from the snapshot")
    return encrypted
