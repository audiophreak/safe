"""Provider wire schemas for structured output (M8, ADR-0045).

SAFE keeps two schemas per AI phase:

- the **canonical** schema (:func:`safe_framework.ai.schemas.output_schema`): every bound, pattern and enumeration.
  Every response is validated against it (:func:`safe_framework.ai.schemas.parse_response`) before anything is
  recorded, whatever the provider enforced;
- the **wire** schema: what a provider's constrained decoding accepts. It is derived from the canonical schema only
  here, at the adapter boundary, and never used for validation.

For the Anthropic Messages API (``output_config.format``, "Structured outputs"), keywords the API does not support
(``minimum``/``maximum``, ``minLength``/``maxLength``, ``pattern``, ``maxItems``, ``minItems`` above 1, ...) are moved
into the field's description by the official SDK helper ``anthropic.transform_schema``. The model sees them; SAFE
enforces them. The result is then audited against the documented limits below. A wire schema that still contains
anything outside the allowlist is refused **before** a request is recorded or sent (fail closed): there is no fallback
to unconstrained output and no other model.

Documented limits (platform.claude.com, "Structured outputs", reviewed 2026-12-05): ``additionalProperties`` must be
false; ``minItems`` only 0 or 1; string formats from a fixed list; no recursive schemas, no ``oneOf``, no ``anyOf``
together with ``type``/``properties``; at most 24 optional properties and 16 union-typed properties per request.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from safe_framework.errors import ValidationFailed

#: keywords the wire schema may contain (anything else is refused before sending)
ALLOWED_KEYWORDS = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "const",
        "anyOf",
        "allOf",
        "$ref",
        "$defs",
        "description",
        "title",
        "format",
        "minItems",
    }
)
SUPPORTED_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})
SUPPORTED_STRING_FORMATS = frozenset(
    {"date-time", "time", "date", "duration", "email", "hostname", "uri", "ipv4", "ipv6", "uuid"}
)
MAX_OPTIONAL_PROPERTIES = 24
MAX_UNION_PROPERTIES = 16
#: canonical keywords the API cannot enforce; the wire schema must carry each one in a description instead
DESCRIBED_KEYWORDS = (
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "pattern",
    "maxItems",
    "uniqueItems",
)


class SchemaIncompatible(ValidationFailed):
    """The wire schema would be rejected by the provider (or SAFE cannot prove it would not). Nothing is sent."""


def anthropic_wire_schema(canonical: dict[str, Any]) -> dict[str, Any]:
    """The Messages API wire schema for a canonical schema: the official SDK transformation, then SAFE's audit."""
    try:
        from anthropic import transform_schema
    except ImportError as exc:  # the provider reports the SDK as missing before this is reached
        raise SchemaIncompatible("the official anthropic SDK (transform_schema) is not installed") from exc
    wire = transform_schema(json.loads(json.dumps(canonical)))  # deep copy: the canonical schema is never modified
    audit_wire_schema(wire)
    return wire


def wire_sha256(wire: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(wire, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _refs(node: Any) -> set[str]:
    if isinstance(node, dict):
        out = {node["$ref"]} if isinstance(node.get("$ref"), str) else set()
        for v in node.values():
            out |= _refs(v)
        return out
    if isinstance(node, list):
        return set().union(*(_refs(v) for v in node)) if node else set()
    return set()


def audit_wire_schema(wire: dict[str, Any]) -> dict[str, int]:
    """Check a wire schema against the documented limits. Raises :class:`SchemaIncompatible` naming the path and the
    keyword; returns the counts that are limited per request."""
    problems: list[str] = []
    counts = {"optional_properties": 0, "union_properties": 0, "objects": 0}
    defs = wire.get("$defs", {})
    if not isinstance(defs, dict):
        problems.append("$defs: must be an object")
        defs = {}

    def walk(node: Any, path: str) -> None:
        if not isinstance(node, dict):
            problems.append(f"{path}: schema node is not an object")
            return
        for k in node:
            if k not in ALLOWED_KEYWORDS:
                problems.append(f"{path}: keyword {k!r} is not supported")
        if "$ref" in node:
            ref = node["$ref"]
            if not (isinstance(ref, str) and ref.startswith("#/$defs/") and ref.removeprefix("#/$defs/") in defs):
                problems.append(f"{path}: $ref {ref!r} is not a local definition")
            if set(node) - {"$ref", "description", "title"}:
                problems.append(f"{path}: $ref with sibling constraints")
            return
        t = node.get("type")
        if isinstance(t, list):
            problems.append(f"{path}: type arrays are not used by SAFE")
        elif t is not None and t not in SUPPORTED_TYPES:
            problems.append(f"{path}: type {t!r} is not supported")
        if "anyOf" in node:
            counts["union_properties"] += 1
            if "type" in node or "properties" in node:
                problems.append(f"{path}: anyOf together with type or properties")
            for i, v in enumerate(node["anyOf"]):
                walk(v, f"{path}.anyOf[{i}]")
        for i, v in enumerate(node.get("allOf", [])):
            walk(v, f"{path}.allOf[{i}]")
        if "format" in node and node["format"] not in SUPPORTED_STRING_FORMATS:
            problems.append(f"{path}: string format {node['format']!r} is not supported")
        if "minItems" in node and node["minItems"] not in (0, 1):
            problems.append(f"{path}: minItems {node['minItems']} (only 0 or 1)")
        if "enum" in node and not all(v is None or isinstance(v, (str, int, float, bool)) for v in node["enum"]):
            problems.append(f"{path}: enum values must be primitive")
        if t == "object":
            counts["objects"] += 1
            if node.get("additionalProperties") is not False:
                problems.append(f"{path}: additionalProperties must be false")
            props = node.get("properties", {})
            required = node.get("required", [])
            unknown = [r for r in required if r not in props]
            if unknown:
                problems.append(f"{path}: required names unknown properties {unknown}")
            counts["optional_properties"] += len([p for p in props if p not in required])
            for name, sub in props.items():
                walk(sub, f"{path}.{name}")
        if t == "array" and "items" in node:
            walk(node["items"], f"{path}[]")

    for name, d in defs.items():
        walk(d, f"$defs.{name}")
    walk({k: v for k, v in wire.items() if k != "$defs"}, "$")
    # recursion: a definition reachable from itself
    graph = {f"#/$defs/{n}": _refs(d) for n, d in defs.items()}
    for start, direct in graph.items():
        seen, todo = set(), list(direct)
        while todo:
            r = todo.pop()
            if r == start:
                problems.append(f"{start}: recursive schema")
                break
            if r not in seen:
                seen.add(r)
                todo.extend(graph.get(r, ()))
    if counts["optional_properties"] > MAX_OPTIONAL_PROPERTIES:
        problems.append(f"{counts['optional_properties']} optional properties (limit {MAX_OPTIONAL_PROPERTIES})")
    if counts["union_properties"] > MAX_UNION_PROPERTIES:
        problems.append(f"{counts['union_properties']} union-typed properties (limit {MAX_UNION_PROPERTIES})")
    if problems:
        raise SchemaIncompatible("provider wire schema refused before sending: " + "; ".join(problems[:10]))
    return counts


def described_constraints(canonical: dict[str, Any]) -> list[tuple[str, str]]:
    """(path, keyword) of every canonical constraint the wire schema must carry in a description (tests)."""
    out: list[tuple[str, str]] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            out.extend((path, k) for k in DESCRIBED_KEYWORDS if k in node)
            if node.get("minItems", 0) > 1:
                out.append((path, "minItems"))
            for k, v in node.items():
                if k in ("properties", "$defs"):
                    for n, sub in v.items():
                        walk(sub, f"{path}.{n}")
                elif k == "items":
                    walk(v, f"{path}[]")
                elif k in ("anyOf", "allOf", "oneOf"):
                    for i, sub in enumerate(v):
                        walk(sub, f"{path}.{k}[{i}]")

    walk(canonical, "$")
    return out
