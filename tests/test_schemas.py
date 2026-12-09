"""Basic schema integrity tests."""

import json

from stackalign.schemas import SCHEMAS


def test_all_schemas_present():
    expected = {"THREAT_HUNTER", "SYSTEMS_ANALYST", "SELF_HEALER", "DAILY_DIGEST"}
    assert set(SCHEMAS.keys()) == expected


def test_schemas_are_json_serializable():
    for name, schema in SCHEMAS.items():
        blob = json.dumps(schema)
        assert isinstance(blob, str)
        restored = json.loads(blob)
        assert restored == schema


def test_threat_hunter_required_fields():
    s = SCHEMAS["THREAT_HUNTER"]
    assert "slice_id" in s["required"]
    assert "candidates" in s["required"]
    assert s["additionalProperties"] is False


def test_severity_enum():
    cand = SCHEMAS["THREAT_HUNTER"]["properties"]["candidates"]["items"]
    severity = cand["properties"]["severity"]
    assert set(severity["enum"]) == {"Critical", "High", "Medium", "Low"}
