"""Minimal, dependency-free JSON Schema validator (the subset our schemas use).

Constrained decoding is a *request* to the inference engine; it is not a
guarantee. Every model output is re-validated here before the router acts on
it, so a buggy grammar sampler, a grammar-less backend, or a swapped model
cannot smuggle unexpected structure into the state machine.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}


def validate(instance: Any, schema: Dict[str, Any], path: str = "$") -> List[str]:
    """Return a list of human-readable violations (empty list == valid)."""
    errs: List[str] = []
    t = schema.get("type")
    if t:
        py = _TYPES[t]
        bad_bool = isinstance(instance, bool) and t in ("integer", "number")
        bad_float = t == "integer" and isinstance(instance, float)
        if not isinstance(instance, py) or bad_bool or bad_float:
            return [f"{path}: expected {t}, got {type(instance).__name__}"]

    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: {instance!r} not in {schema['enum']}")

    if isinstance(instance, str):
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errs.append(f"{path}: does not match {schema['pattern']}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errs.append(f"{path}: above maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        item_schema = schema.get("items")
        if item_schema:
            for i, item in enumerate(instance):
                errs.extend(validate(item, item_schema, f"{path}[{i}]"))

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in instance:
                errs.append(f"{path}: missing required '{req}'")
        if schema.get("additionalProperties") is False:
            for key in instance:
                if key not in props:
                    errs.append(f"{path}: unexpected property '{key}'")
        for key, sub in props.items():
            if key in instance:
                errs.extend(validate(instance[key], sub, f"{path}.{key}"))
    return errs
