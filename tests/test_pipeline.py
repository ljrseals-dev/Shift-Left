import json, subprocess
from pathlib import Path
from stackalign.healing_gate import PatchVerificationGate
from stackalign.router import (HarnessState, ModelProcessConfig, ModelWorkerProcess, ShiftLeftRouter, state_schemas)
from stackalign.slicer import DeterministicSlicer


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *a],
                          capture_output=True, text=True, check=True).stdout


def make_repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "a.sh").write_text('#!/bin/bash\nf() {\n  eval "$1"\n}\n')
    (tmp_path / "check.sh").write_text('#!/bin/bash\ngrep -q "eval" a.sh && exit 1 || exit 0\n')
    git(tmp_path, "add", "-A"); git(tmp_path, "commit", "-qm", "init")
    return tmp_path


GOOD = '--- a/a.sh\n+++ b/a.sh\n@@ -1,4 +1,4 @@\n #!/bin/bash\n f() {\n-  eval "$1"\n+  printf \'%s\\n\' "$1"\n }\n'


class Fake(ModelWorkerProcess):
    def __init__(self, cfg, diff):
        super().__init__(cfg); self.diff = diff
    def _execute_constrained_call(self, **kw):
        p = json.loads(kw["user_payload"]); s = None
        if "static_hints" in p:
            return json.dumps({"slice_id": p["slice"]["id"], "candidates": p["static_hints"] + [
                {"id": "CAND-777", "file": "other.sh", "line_start": 1, "line_end": 1, "cwe_category": "CWE-78",
                 "severity": "Critical", "evidence": "hallucinated"}]})
        if "candidates" in p:
            return json.dumps({"verified_findings": [dict(c, systems_impact="x", confidence="High") for c in p["candidates"]
                                                     if "file" in c and c["id"] != "CAND-777"] and [
                {"id": c["id"], "file": c["file"], "line_start": c["line_start"], "line_end": c["line_end"],
                 "cwe_category": c["cwe_category"], "severity": c["severity"], "systems_impact": "x", "confidence": "High"}
                for c in p["candidates"]], "blast_radius_notes": "n"})
        return json.dumps({"patches": [{"finding_id": p["finding"]["id"], "action": "Update",
                                        "unified_diff": self.diff, "verification_check": "check.sh"}]})


def run(tmp_path, diff, protected=()):
    repo = make_repo(tmp_path)
    cfg = ModelProcessConfig("fake", state_schemas=state_schemas())
    gate = PatchVerificationGate(repo, [["bash", "check.sh"]])
    r = ShiftLeftRouter(Fake(cfg, diff), {}, gate, protected, True, "heal/daily-20260101",
                         pending_signoff_path=repo / ".stackalign" / "pending_signoff.json")
    sl = [s for f in DeterministicSlicer(repo).get_all_files() for s in DeterministicSlicer(repo).slice_file(f)]
    return repo, r.run("t", sl)


def test_high_severity_patch_is_held_until_signoff(tmp_path):
    repo, res = run(tmp_path, GOOD)
    assert res.exit_code == 1 and res.dropped >= 1
    assert not res.promoted and res.signoff_required
    assert git(repo, "branch", "--list", "heal/*").strip() == ""
    pending = json.loads((repo / ".stackalign" / "pending_signoff.json").read_text())
    assert pending["pending"]["CAND-001"]["verification"] == "passed"
    assert "eval" in (repo / "a.sh").read_text()
    assert git(repo, "status", "--porcelain").strip() == "?? .stackalign/"
    assert res.digest["baseline_health"] == "Critical" and res.digest["resolved_count"] == 0


def test_failing_patch_is_discarded(tmp_path):
    bad = GOOD.replace('printf \'%s\\n\' "$1"', 'eval2 "$1" # eval')   # still contains 'eval' -> gate fails
    repo, res = run(tmp_path, bad)
    assert not res.promoted and any("gate" in r or "guard" in r for r in res.open_risks)
    assert git(repo, "branch", "--list", "heal/*").strip() == ""
    assert res.digest["baseline_health"] == "Critical"


def test_protected_path_never_patched(tmp_path):
    repo, res = run(tmp_path, GOOD, protected=["a.sh"])
    assert not res.promoted and any("protected" in r for r in res.open_risks)


def test_schema_fault_exit_2(tmp_path):
    repo = make_repo(tmp_path)
    class Broken(ModelWorkerProcess):
        def _execute_constrained_call(self, **kw): return "{}"
    w = Broken(ModelProcessConfig("b", state_schemas=state_schemas(), max_retries_per_state=1))
    sl = DeterministicSlicer(repo).slice_file(repo / "a.sh")
    res = ShiftLeftRouter(w, {}).run("t", sl)
    assert res.exit_code == 2 and "THREAT_HUNTER" in res.fault
