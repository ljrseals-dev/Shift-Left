"""
Strict JSON Schemas for constrained decoding.

Bind these schemas directly to your inference engine's grammar sampler
(llama.cpp JSON schema mode, vLLM structured outputs, or Outlines) so
every agent state returns deterministic, parseable payloads.
"""

from typing import Any, Dict

SCHEMAS: Dict[str, Dict[str, Any]] = {
    "THREAT_HUNTER": {
        "type": "object",
        "additionalProperties": False,
        "required": ["slice_id", "candidates"],
        "properties": {
            "slice_id": {"type": "string"},
            "candidates": {
                "type": "array",
                "maxItems": 25,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "id",
                        "file",
                        "line_start",
                        "line_end",
                        "cwe_category",
                        "severity",
                        "evidence",
                    ],
                    "properties": {
                        "id": {
                            "type": "string",
                            "pattern": "^CAND-[0-9]{3}$",
                        },
                        "file": {"type": "string"},
                        "line_start": {"type": "integer", "minimum": 1},
                        "line_end": {"type": "integer", "minimum": 1},
                        "cwe_category": {
                            "type": "string",
                            "pattern": "^CWE-[0-9]+$",
                        },
                        "severity": {
                            "type": "string",
                            "enum": ["Critical", "High", "Medium", "Low"],
                        },
                        "evidence": {"type": "string", "maxLength": 600},
                    },
                },
            },
        },
    },
    "SYSTEMS_ANALYST": {
        "type": "object",
        "additionalProperties": False,
        "required": ["verified_findings", "blast_radius_notes"],
        "properties": {
            "blast_radius_notes": {"type": "string", "maxLength": 500},
            "verified_findings": {
                "type": "array",
                "maxItems": 25,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "id",
                        "file",
                        "line_start",
                        "line_end",
                        "cwe_category",
                        "severity",
                        "systems_impact",
                        "confidence",
                    ],
                    "properties": {
                        "id": {"type": "string", "pattern": "^CAND-[0-9]{3}$"},
                        "file": {"type": "string"},
                        "line_start": {"type": "integer", "minimum": 1},
                        "line_end": {"type": "integer", "minimum": 1},
                        "cwe_category": {"type": "string", "pattern": "^CWE-[0-9]+$"},
                        "severity": {
                            "type": "string",
                            "enum": ["Critical", "High", "Medium", "Low"],
                        },
                        "systems_impact": {"type": "string", "maxLength": 400},
                        "confidence": {
                            "type": "string",
                            "enum": ["High", "Medium", "Low"],
                        },
                    },
                },
            },
        },
    },
    "SELF_HEALER": {
        "type": "object",
        "additionalProperties": False,
        "required": ["patches"],
        "properties": {
            "patches": {
                "type": "array",
                "maxItems": 3,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "finding_id",
                        "action",
                        "unified_diff",
                        "verification_check",
                    ],
                    "properties": {
                        "finding_id": {"type": "string"},
                        "action": {
                            "type": "string",
                            "enum": ["Update", "Rewrite", "Reconfigure"],
                        },
                        "unified_diff": {"type": "string", "maxLength": 20000},
                        "verification_check": {"type": "string", "maxLength": 400},
                    },
                },
            }
        },
    },
    "DAILY_DIGEST": {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "run_id",
            "resolved_count",
            "open_risks",
            "baseline_health",
        ],
        "properties": {
            "run_id": {"type": "string"},
            "resolved_count": {"type": "integer", "minimum": 0},
            "open_risks": {"type": "array", "items": {"type": "string", "maxLength": 400}},
            "baseline_health": {
                "type": "string",
                "enum": ["Healthy", "Degraded", "Critical"],
            },
        },
    },
}
