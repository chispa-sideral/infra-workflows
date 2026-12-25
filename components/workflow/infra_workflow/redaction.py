"""Known secret values, removed from reported failure detail and masked in the job log."""

import json
import os
import sys

MINIMUM = 8
REDACTED = "[redacted]"
# Public login values that stay readable in failure detail.
PUBLIC_NAMES = {"GITHUB_OWNER"}
_secrets, _masked = set(), set()


def secret_name(name):
    name = name.upper()
    return not name.endswith("_ID") and any(part in name for part in ("SECRET", "TOKEN", "KEY", "PASSWORD", "PRIVATE"))


def protect(value, mask=True):
    """Register a value for removal from failure detail.

    With `mask`, the runner also masks each of its lines in this job's log and drops any job output
    that contains one, so identifiers that may legitimately reach outputs are registered without it.
    """
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        return
    lines = [line.strip() for line in value.splitlines()]
    for item in {value.strip(), *lines}:
        if len(item) >= MINIMUM:
            _secrets.add(item)
    # `::add-mask::` takes one line; later lines of a multi-line value would print as log text.
    for line in lines if mask and os.environ.get("GITHUB_ACTIONS") == "true" else []:
        if len(line) >= MINIMUM and line not in _masked:
            _masked.add(line)
            print("::add-mask::" + line, flush=True)


def protect_tree(value, name=""):
    """Every leaf of a JSON value; leaves under secret-looking names are also masked."""
    if isinstance(value, dict):
        for key, item in value.items():
            protect_tree(item, key)
    elif isinstance(value, list):
        for item in value:
            protect_tree(item, name)
    else:
        protect(value, mask=secret_name(name))


def protect_bootstrap(raw):
    """Mask the brokered age identities and the derived plan key without masking public repository IDs."""
    if not raw:
        return
    try:
        parsed = json.loads(raw)
    except ValueError:
        protect(raw, mask=True)
        return
    if not isinstance(parsed, dict):
        protect(raw, mask=True)
        return
    for key in ("state_age_key", "previous_state_age_key", "config_age_key"):
        protect(parsed.get(key), mask=True)
    age_key = parsed.get("state_age_key")
    if isinstance(age_key, str):
        try:
            from .runtime import derive_saved_plans_master

            protect(derive_saved_plans_master(age_key), mask=True)
        except Exception:
            pass


def protect_process_secrets(env):
    """Tokens and inputs the workflow hands this job."""
    for name in (
        "GH_TOKEN",
        "INFRA_STATE_TOKEN",
        "INFRA_GITHUB_PROVIDER_TOKEN",
        "INFRA_PROJECT_AGE_KEY",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "ACTIONS_RUNTIME_TOKEN",
    ):
        protect(env.get(name))
    protect_bootstrap(env.get("INFRA_BOOTSTRAP", ""))
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        protect(env.get(name), mask=False)
    try:
        protect_tree(json.loads(env.get("INFRA_PROJECT_INPUTS") or "{}"))
    except ValueError:
        protect(env.get("INFRA_PROJECT_INPUTS"), mask=False)
    protect_tree(json.loads(env.get("INFRA_ISSUED") or "{}"))
    sys.stdout.flush()


def protect_credentials(credentials):
    """Provider login variables: secret-named ones are masked, every value is removed from detail."""
    for name, value in credentials.items():
        if name not in PUBLIC_NAMES:
            protect(value, mask=secret_name(name))


def forms(secret):
    """The value as it may appear quoted in a provider's response body."""
    escaped = json.dumps(secret)[1:-1]
    return {
        secret,
        # As Python prints a string inside a list or mapping, which is how Ansible's messages quote values:
        # by itself, and in the single quotes that a double quote around it forces.
        repr(secret)[1:-1],
        repr('"' + secret)[2:-1],
        escaped,
        json.dumps(escaped)[1:-1],
        escaped.replace("/", "\\/"),
        escaped.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e"),
    }


def redacted(text):
    """`text` with every occurrence of a registered value, in any of its quoted forms, replaced.

    Overlapping occurrences are merged, so no part of either value survives.
    """
    spans = []
    for form in {form for secret in _secrets for form in forms(secret)}:
        start = text.find(form)
        while start != -1:
            spans.append((start, start + len(form)))
            start = text.find(form, start + 1)
    result, position = [], 0
    for start, end in sorted(spans):
        if start > position:
            result += [text[position:start], REDACTED]
        elif not result:
            result.append(REDACTED)
        position = max(position, end)
    return "".join(result) + text[position:]


def scrubbed(value):
    """`value` without any registered secret, in keys, strings and numbers alike."""
    if isinstance(value, dict):
        return {redacted(key): scrubbed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrubbed(item) for item in value]
    if isinstance(value, str):
        return redacted(value)
    text = json.dumps(value)
    return value if redacted(text) == text else REDACTED
