"""Tests for SARIF export and slice cache."""

import json
from pathlib import Path

from stackalign.schemas import SCHEMAS
from stackalign.telemetry import SliceCache, export_sarif


def test_export_sarif(tmp_path: Path):
    findings = [
        {
            "cwe_category": "CWE-89",
            "severity": "High",
            "systems_impact": "SQL injection reachable from public API",
            "file": "app/db.py",
            "line_start": 42,
            "line_end": 48,
        }
    ]
    out = tmp_path / "report.sarif"
    export_sarif(findings, out)

    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1
    result = doc["runs"][0]["results"][0]
    assert result["ruleId"] == "CWE-89"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 42


def test_slice_cache_roundtrip(tmp_path: Path):
    cache = SliceCache(tmp_path / "cache.json")
    key = cache.make_key(
        slice_sha256="abc123",
        prompt_version="1.0.0",
        schema=SCHEMAS["THREAT_HUNTER"],
    )
    assert cache.get(key) is None

    findings = [{"id": "CAND-001", "severity": "Low"}]
    cache.put(key, findings)
    cache.save()

    cache2 = SliceCache(tmp_path / "cache.json")
    assert cache2.get(key) == findings
