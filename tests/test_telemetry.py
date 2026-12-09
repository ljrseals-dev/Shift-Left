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
    from stackalign.slicer import CodeSlice

    secret = tmp_path / "private" / "cache.key"
    sl = CodeSlice("app.py::f:4", "app.py", 4, 8, "abc123", "source", "py")
    cache = SliceCache(tmp_path / "cache.json", secret)
    key = cache.make_key("abc123", "prompt-bundle-sha256", SCHEMAS["THREAT_HUNTER"])
    assert cache.get(key, sl) is None
    findings = [{
        "id": "CAND-001", "uid": "app.py:4:CWE-89", "file": "app.py",
        "line_start": 4, "line_end": 5, "cwe_category": "CWE-89",
        "severity": "Low", "confidence": "Medium", "systems_impact": "SQL injection",
    }]
    cache.put(key, findings, sl)
    cache.save()
    cache2 = SliceCache(tmp_path / "cache.json", secret)
    assert cache2.get(key, sl) == findings
    data = json.loads((tmp_path / "cache.json").read_text(encoding="utf-8"))
    data[key]["verified_findings"][0]["severity"] = "Critical"
    (tmp_path / "cache.json").write_text(json.dumps(data), encoding="utf-8")
    assert SliceCache(tmp_path / "cache.json", secret).get(key, sl) is None

def test_cache_rejects_authenticated_but_invalid_findings(tmp_path: Path):
    from stackalign.slicer import CodeSlice

    secret = tmp_path / "private" / "cache.key"
    sl = CodeSlice("app.py::f:4", "app.py", 4, 8, "abc123", "source", "py")
    cache = SliceCache(tmp_path / "cache.json", secret)
    key = cache.make_key("abc123", "prompt-bundle-sha256", SCHEMAS["THREAT_HUNTER"])
    invalid = [{
        "id": "CAND-001", "uid": "wrong.py:2:CWE-89", "file": "wrong.py",
        "line_start": 2, "line_end": 99, "cwe_category": "CWE-89",
        "severity": "Severe", "confidence": "Medium", "systems_impact": "invalid",
    }]
    cache.put(key, invalid, sl)
    cache.save()
    assert SliceCache(tmp_path / "cache.json", secret).get(key, sl) is None
