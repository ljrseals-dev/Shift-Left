"""Local slice cache and SARIF 2.1.0 exporter.

The cache is an optimization, never an authority: malformed or incompatible
cache files degrade to misses. Writes use replace-on-success so interruption
cannot leave a partially written JSON document.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

CACHE_VERSION = "1.0.0"


def _schema_hash(schema: Dict[str, Any]) -> str:
    blob = json.dumps(schema, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


class SliceCache:
    """JSON-backed cache keyed by slice content, prompt version, and schema."""

    def __init__(self, cache_path: Path):
        self.cache_path = Path(cache_path)
        self._data: Dict[str, Any] = {}
        if self.cache_path.exists():
            try:
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._data = {
                        key: entry
                        for key, entry in data.items()
                        if isinstance(key, str)
                        and isinstance(entry, dict)
                        and entry.get("version") == CACHE_VERSION
                        and isinstance(entry.get("verified_findings"), list)
                        and all(isinstance(item, dict) for item in entry["verified_findings"])
                    }
            except (json.JSONDecodeError, OSError, UnicodeDecodeError):
                # A bad cache is a cold cache, not a scan failure.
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
        findings = entry.get("verified_findings")
        if not isinstance(findings, list) or not all(
            isinstance(finding, dict) for finding in findings
        ):
            return None
        return findings

    def put(self, key: str, verified_findings: List[Dict[str, Any]]) -> None:
        self._data[key] = {
            "version": CACHE_VERSION,
            "verified_findings": verified_findings,
        }

    def save(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{self.cache_path.name}.", suffix=".tmp",
            dir=str(self.cache_path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(self._data, stream, indent=2, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, self.cache_path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise


def export_sarif(
    findings: List[Dict[str, Any]],
    output_path: Path,
    tool_name: str = "Shift-Left-Proactive-Security",
    tool_version: str = "2.0.0",
) -> None:
    """Write a SARIF 2.1.0 document from verified findings."""
    level_map = {
        "Critical": "error",
        "High": "error",
        "Medium": "warning",
        "Low": "note",
    }
    results = []
    for finding in findings:
        severity = finding.get("severity", "Medium")
        results.append(
            {
                "ruleId": finding.get("cwe_category", "CWE-000"),
                "level": level_map.get(severity, "warning"),
                "message": {
                    "text": str(
                        finding.get("systems_impact")
                        or finding.get("evidence")
                        or "Finding"
                    )
                },
                "partialFingerprints": {
                    "stackalign/uid/v1": str(finding.get("uid", ""))
                },
                "properties": {
                    "confidence": finding.get("confidence", "Unknown")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.get("file", "unknown")
                            },
                            "region": {
                                "startLine": int(finding.get("line_start", 1)),
                                "endLine": int(finding.get("line_end", 1)),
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
        json.dumps(sarif_doc, indent=2) + "\n",
        encoding="utf-8",
    )
