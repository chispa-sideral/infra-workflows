"""Preview execution-safety/effect decisions; approval is never produced by apply."""

import json
from pathlib import Path
import re

from .contracts import Rejected, digest, require, sha256


def prompt(phase):
    require(phase in {"source", "effects"}, "invalid review phase")
    return (Path(__file__).resolve().parents[1] / "jobs" / "review-gate" / "prompts" / f"{phase}.md").read_text()


def decision_schema(phase):
    require(phase in {"source", "effects"}, "invalid review phase")
    assessments = ["safety_assessment"] if phase == "source" else ["scope_assessment", "effects_assessment"]
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["decision", *assessments, "reasons"],
        "properties": {
            "decision": {"type": "string", "enum": ["approve", "reject", "escalate"]},
            **{key: {"type": "string"} for key in assessments},
            "reasons": {"type": "array", "minItems": 1, "items": {"type": "string"}},
        },
    }


def packet(phase, identity, specification, approved_scope, sources, preview=None):
    require(phase in {"source", "effects"}, "invalid review phase")
    required = {
        "repository_id",
        "source_sha",
        "implementation_sha",
        "workflow_sha",
        "workflow_repository",
        "state_repository",
        "config_commit",
        "run_id",
        "run_attempt",
        "operation",
        "operation_id",
    }
    require(
        isinstance(identity, dict)
        and set(identity) == required
        and all(isinstance(value, str) and value for value in identity.values()),
        "review identity incomplete",
    )
    require(isinstance(specification, dict) and bool(specification), "native infrastructure specification missing")
    require(identity["operation"] in {"apply", "preview"}, "invalid review operation")
    require(isinstance(approved_scope, dict) and bool(approved_scope), "approved execution scope missing")
    require(
        isinstance(sources, dict)
        and bool(sources)
        and all(isinstance(path, str) and isinstance(body, str) for path, body in sources.items()),
        "review source bundle missing",
    )
    if phase == "effects":
        if not isinstance(preview, dict) or not all(preview.get(key) for key in ["status", "plan_sha256"]):
            raise Rejected("actual preview binding missing")
        require(isinstance(preview.get("effects"), dict), "substantive preview effects missing")
    else:
        require(preview is None, "source review cannot claim a preview")
    value = {
        "phase": phase,
        "identity": identity,
        "specification": specification,
        "approved_scope": approved_scope,
        "sources": sources,
        "preview": preview,
        "prompt_sha256": digest(prompt(phase)),
    }
    require(
        len(json.dumps(value, allow_nan=False).encode()) <= 500000,
        "review input exceeds model budget; escalation required",
    )
    return value | {"binding": digest(value)}


def review_document(data, review_sha256):
    """The planner's review.json, only when its bytes have the digest the planner output."""
    require(isinstance(data, bytes) and len(data) <= 1048576, "preview review exceeds limit")
    require(
        isinstance(review_sha256, str)
        and re.fullmatch(r"[a-f0-9]{64}", review_sha256)
        and sha256(data) == review_sha256,
        "preview review differs from the planner's output",
    )
    return json.loads(data)


def effects_packet(prepared, review, plan_sha256):
    """The scope-gate packet: the planner's redacted review of one saved plan of the reviewed source.

    The decision binding covers the identity (source SHA, run and attempt) and `plan_sha256`.
    """
    require(
        isinstance(review, dict)
        and set(review) == {"source_sha", "state_blob", "state_commit", "plan_sha256", "stacks"},
        "invalid preview review fields",
    )
    require(review["source_sha"] == prepared["identity"]["source_sha"], "preview belongs to another source")
    require(
        isinstance(plan_sha256, str)
        and re.fullmatch(r"[a-f0-9]{64}", plan_sha256)
        and review["plan_sha256"] == plan_sha256,
        "preview describes another saved plan",
    )
    require(
        isinstance(review["state_blob"], str) and re.fullmatch(r"(?:[a-f0-9]{40})?", review["state_blob"]),
        "invalid reviewed state blob",
    )
    require(
        isinstance(review["state_commit"], str) and re.fullmatch(r"[a-f0-9]{40}", review["state_commit"]),
        "invalid reviewed state commit",
    )
    entries = review["stacks"]
    require(
        isinstance(entries, list)
        and [e.get("id") for e in entries] == [s["id"] for s in prepared["specification"]["stacks"]],
        "preview stack identity differs",
    )
    require(all(e["preview"]["status"] in {"changes", "no_changes"} for e in entries), "incomplete preview")
    effects = {entry["id"]: entry["preview"].get("effects") for entry in entries}
    require(
        all(isinstance(effect, dict) and isinstance(effect.get("resources"), list) for effect in effects.values()),
        "reviewable preview effects missing",
    )
    preview = {
        "status": "changes" if any(e["preview"]["status"] == "changes" for e in entries) else "no_changes",
        "plan_sha256": plan_sha256,
        "state_blob": review["state_blob"],
        "state_commit": review["state_commit"],
        "effects": effects,
        "limitations": {e["id"]: e["preview"].get("limitations", []) for e in entries},
        "drift_observed": any(e["preview"].get("drift_observed", False) for e in entries),
    }
    return packet(
        "effects",
        prepared["identity"],
        prepared["specification"],
        prepared["approved_scope"],
        prepared["sources"],
        preview,
    )


def validate(decision, review_packet):
    """Validate a trusted review producer's result; this does not prove provenance."""
    fields = set(decision_schema(review_packet["phase"])["required"])
    require(isinstance(decision, dict) and set(decision) == fields | {"binding"}, "invalid AI decision fields")
    expected = digest({key: value for key, value in review_packet.items() if key != "binding"})
    require(
        review_packet.get("binding") == expected and decision["binding"] == expected,
        "AI decision does not match reviewed inputs",
    )
    require(decision["decision"] in {"approve", "reject", "escalate"}, "invalid AI decision")
    for key in fields - {"decision", "reasons"}:
        require(isinstance(decision[key], str) and bool(decision[key].strip()), "AI assessment missing")
    require(
        isinstance(decision["reasons"], list)
        and bool(decision["reasons"])
        and all(isinstance(reason, str) and reason.strip() for reason in decision["reasons"]),
        "AI rationale missing",
    )
    if review_packet["phase"] == "effects" and decision["decision"] == "approve":
        require(
            review_packet["preview"]["status"] in {"changes", "no_changes"},
            "incomplete/failed preview cannot be approved",
        )
    return decision


def adapter_result(adapter, conclusion, structured_output, review_packet):
    require(conclusion == "success", f"{adapter} review did not complete")
    require(
        isinstance(structured_output, str) and len(structured_output.encode()) <= 16384,
        f"{adapter} structured output missing or oversized",
    )
    try:
        decision = json.loads(structured_output)
    except ValueError:
        raise Rejected(f"{adapter} did not return a structured decision") from None
    require(
        isinstance(decision, dict) and set(decision) == set(decision_schema(review_packet["phase"])["required"]),
        "invalid AI decision fields",
    )
    # The same trusted job attaches its packet identity to its own fresh model
    # response. The model neither selects nor echoes an authorization binding.
    return validate(decision | {"binding": review_packet["binding"]}, review_packet)
