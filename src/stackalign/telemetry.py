"""Local slice cache and SARIF 2.1.0 exporter.

Cache data is untrusted workspace input. Entries are accepted only when they
are bound to the exact slice and authenticated with a per-user key stored
outside the repository. Invalid entries degrade to misses.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

CACHE_VERSION = "2.0.0"
ALLOWED_SEVERITIES = {"Critical", "High", "Medium", "Low"}
ALLOWED_CONFIDENCE = {"High", "Medium", "Low"}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _schema_hash(schema: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(schema)).hexdigest()


def _load_or_create_key(path: Path) -> Optional[bytes]:
    """Load a user-private HMAC key; never store it under the scanned workspace."""
    path = Path(path).expanduser()
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            fd = None
        if fd is not None:
            key = os.urandom(32)
            with os.fdopen(fd, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
        if os.name == "posix" and (path.stat().st_mode & 0o077):
            return None
        key = path.read_bytes()
        return key if len(key) == 32 else None
    except OSError:
        return None


def validate_cached_finding(item: Any, expected_file: str, slice_start: int, slice_end: int) -> Optional[Dict[str, Any]]:
    if not isinstance(item, dict):
        return None
    required = ("id", "file", "cwe_category", "severity", "systems_impact", "confidence", "uid")
    if any(not isinstance(item.get(k), str) or not item[k].strip() for k in required):
        return None
    if item["file"] != expected_file or item["severity"] not in ALLOWED_SEVERITIES:
        return None
    if item["confidence"] not in ALLOWED_CONFIDENCE or not re.fullmatch(r"CWE-[0-9]+", item["cwe_category"]):
        return None
    start, end = item.get("line_start"), item.get("line_end")
    if (isinstance(start, bool) or isinstance(end, bool) or not isinstance(start, int)
            or not isinstance(end, int) or start < slice_start or end > slice_end or start > end):
        return None
    return dict(item)


class SliceCache:
    """JSON cache whose entries are bound to slice, prompt and schema digests."""

    def __init__(self, cache_path: Path, integrity_key_path: Optional[Path] = None):
        self.cache_path = Path(cache_path)
        if integrity_key_path is None:
            integrity_key_path = Path.home() / ".config" / "stackalign" / "cache.key"
        self._key = _load_or_create_key(Path(integrity_key_path))
        self._data: Dict[str, Any] = {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._data = data
        except (FileNotFoundError, json.JSONDecodeError, OSError, UnicodeDecodeError):
            pass

    def make_key(self, slice_sha256: str, prompt_version: str, schema: Dict[str, Any]) -> str:
        payload = {"slice_sha256": slice_sha256, "prompt_bundle_sha256": prompt_version,
                   "schema_version": _schema_hash(schema)}
        return hashlib.sha256(_canonical(payload)).hexdigest()

    def get(self, key: str, sl=None) -> Optional[List[Dict[str, Any]]]:
        if self._key is None or sl is None:
            return None
        entry = self._data.get(key)
        if not isinstance(entry, dict) or entry.get("version") != CACHE_VERSION:
            return None
        findings, tag = entry.get("verified_findings"), entry.get("hmac_sha256")
        if (entry.get("slice_sha256") != sl.sha256 or not isinstance(findings, list)
                or not isinstance(tag, str)):
            return None
        signed = {"cache_key": key, "slice_sha256": sl.sha256, "verified_findings": findings}
        expected = hmac.new(self._key, _canonical(signed), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(tag, expected):
            return None
        clean = []
        for finding in findings:
            validated = validate_cached_finding(finding, sl.file_path, sl.line_start, sl.line_end)
            if validated is None:
                return None
            clean.append(validated)
        return clean

    def put(self, key: str, verified_findings: List[Dict[str, Any]], sl=None) -> None:
        if self._key is None or sl is None:
            return
        findings = [dict(item) for item in verified_findings]
        signed = {"cache_key": key, "slice_sha256": sl.sha256, "verified_findings": findings}
        self._data[key] = {"version": CACHE_VERSION, "slice_sha256": sl.sha256,
                           "verified_findings": findings,
                           "hmac_sha256": hmac.new(self._key, _canonical(signed), hashlib.sha256).hexdigest()}

    def save(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{self.cache_path.name}.", suffix=".tmp", dir=str(self.cache_path.parent))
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


def export_sarif(findings: List[Dict[str, Any]], output_path: Path,
                 tool_name: str = "Shift-Left-Proactive-Security", tool_version: str = "2.0.0") -> None:
    level_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    results = []
    for finding in findings:
        severity = finding.get("severity", "Medium")
        results.append({
            "ruleId": finding.get("cwe_category", "CWE-000"),
            "level": level_map.get(severity, "warning"),
            "message": {"text": str(finding.get("systems_impact") or finding.get("evidence") or "Finding")},
            "partialFingerprints": {"stackalign/uid/v1": str(finding.get("uid", ""))},
            "properties": {"confidence": finding.get("confidence", "Unknown")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding.get("file", "unknown")},
                                                "region": {"startLine": int(finding.get("line_start", 1)),
                                                           "endLine": int(finding.get("line_end", 1))}}}],
        })
    sarif_doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                 "runs": [{"tool": {"driver": {"name": tool_name, "version": tool_version}}, "results": results}]}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
