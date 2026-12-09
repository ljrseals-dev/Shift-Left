import hashlib
import json
from pathlib import Path

from stackalign.router import ShiftLeftRouter
from stackalign.slicer import CodeSlice


PATCH = """--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-print('old')
+print('new')
"""


class Worker:
    def infer(self, *args, **kwargs):
        return {"patches": [{"finding_id": "CAND-001", "unified_diff": PATCH}]}


class Gate:
    def __init__(self):
        self.verified = 0
        self.promoted = 0

    def verify_patch(self, diff):
        self.verified += 1
        return True, "verified"

    def promote(self, diff, branch, message):
        self.promoted += 1
        return True, "committed"


def _inputs(tmp_path: Path, approvals=None):
    gate = Gate()
    router = ShiftLeftRouter(
        Worker(), {}, gate=gate, heal=True,
        pending_signoff_path=tmp_path / ".stackalign" / "pending_signoff.json",
        approved_patch_hashes=approvals or {},
    )
    sl = CodeSlice("app.py::f:1", "app.py", 1, 1, "slice-hash", "print('old')", "py")
    finding = {
        "id": "CAND-001", "uid": "app.py:1:CWE-89", "file": "app.py",
        "line_start": 1, "line_end": 1, "cwe_category": "CWE-89",
        "severity": "High", "confidence": "High", "systems_impact": "impact",
    }
    return router, gate, sl, finding


def test_high_finding_is_verified_and_held_until_exact_approval(tmp_path):
    router, gate, sl, finding = _inputs(tmp_path)
    result = type("Result", (), {"open_risks": [], "signoff_required": [], "promoted": []})()
    router._heal("run-1", sl, finding, result)

    assert gate.verified == 1
    assert gate.promoted == 0
    assert result.signoff_required == [finding["uid"]]
    pending = json.loads((tmp_path / ".stackalign" / "pending_signoff.json").read_text())
    record = pending["pending"]["CAND-001"]
    assert record["verification"] == "passed"
    assert record["patch_sha256"] == hashlib.sha256(PATCH.encode()).hexdigest()


def test_high_finding_promotes_only_with_matching_patch_digest(tmp_path):
    held_router, held_gate, sl, finding = _inputs(tmp_path)
    held_result = type("Result", (), {"open_risks": [], "signoff_required": [], "promoted": []})()
    held_router._heal("run-1", sl, finding, held_result)
    assert held_gate.promoted == 0

    digest = hashlib.sha256(PATCH.encode()).hexdigest()
    router, gate, sl, finding = _inputs(tmp_path, {"CAND-001": digest})
    assert "CAND-001" in router.pending_signoff
    result = type("Result", (), {"open_risks": [], "signoff_required": [], "promoted": []})()
    router._heal("run-2", sl, finding, result)

    assert gate.verified == 1
    assert gate.promoted == 1
    assert result.promoted == [finding["uid"]]
    pending = json.loads((tmp_path / ".stackalign" / "pending_signoff.json").read_text())
    assert pending["pending"] == {}
