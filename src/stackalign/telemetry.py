"""
Local Slice Cache & SARIF 2.1.0 Exporter.

* Slice Hash Cache (.stackalign/cache.json): Stores verified findings keyed by
  (slice_sha256 + prompt_version + schema_hash). Unchanged functions skip
  LLM inference completely.
* SARIF 2.1.0 Artifact (.stackalign/daily_report.sarif): Standardizes findings
  for local editors (VS Code SARIF Viewer) and local Git hooks.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


CACHE_VERSION = "1.0.0"


def _schema_hash(schema: Dict[str, Any]) -> str:
    blob = json.dumps(schema, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


class SliceCache:
    """Simple JSON-backed cache keyed by slice content hash + prompt/schema versions."""

    def __init__(self, cache_path: Path):
        self.cache_path = cache_path
        self._data: Dict[str, Any] = {}
        if cache_path.exists():
            try:
                data = json.loads(cache_path.read_text(encoding="utf-8"))
                # A tampered/garbled cache must degrade to "miss", never to trusted findings.
                self._data = data if isinstance(data, dict) else {}
            except (json.JSONDecodeError, OSError, UnicodeDecodeError):
                self._data = {}

    def make_key(
        self,
        slice_sha256: str,
        prompt_version: str,
        schema: Dict[str, Any],
    ) -> str:
        return f"{slice_sha256}:{prompt_version}:{_schema_hash(schema)}"

    def get(self, key: str) -> Optional[List[Dict[str, Any]]]:
        entry = self._data.get(key)
        if not isinstance(entry, dict):
            return None
        found = entry.get("verified_findings")
        return found if isinstance(found, list) and all(isinstance(f, dict) for f in found) else None

    def put(self, key: str, verified_findings: List[Dict[str, Any]]) -> None:
        self._data[key] = {
            "version": CACHE_VERSION,
            "verified_findings": verified_findings,
        }

    def save(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps(self._data, indent=2, sort_keys=True),
            encoding="utf-8",
        )


def export_sarif(
    findings: List[Dict[str, Any]],
    output_path: Path,
    tool_name: str = "Shift-Left-Proactive-Security",
    tool_version: str = "2.0.0",
) -> None:
    """Write a SARIF 2.1.0 document from a list of verified findings."""
    level_map = {
        "Critical": "error",
        "High": "error",
        "Medium": "warning",
        "Low": "note",
    }

    results = []
    for f in findings:
        severity = f.get("severity", "Medium")
        level = level_map.get(severity, "warning")
        message_text = f.get("systems_impact") or f.get("evidence") or "Finding"
        results.append(
            {
                "ruleId": f.get("cwe_category", "CWE-000"),
                "level": level,
                "message": {"text": str(message_text)},
                "partialFingerprints": {"stackalign/uid/v1": str(f.get("uid", ""))},
                "properties": {"confidence": f.get("confidence", "Unknown")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.get("file", "unknown")
                            },
                            "region": {
                                "startLine": int(f.get("line_start", 1)),
                                "endLine": int(f.get("line_end", 1)),
                            },
                        }
                    }
                ],
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                    }
                },
                "results": results,
            }
        ],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(sarif_doc, indent=2),
        encoding="utf-8",
    )
