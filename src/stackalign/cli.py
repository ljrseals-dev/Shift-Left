"""Command-line entry point for the Shift-Left Proactive Security harness."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shlex
import sys
from pathlib import Path
from typing import List

from .healing_gate import PatchVerificationGate
from .profiles import list_profiles, load_profile
from .router import (HarnessFault, HarnessState, ModelProcessConfig, ShiftLeftRouter, state_schemas, PROMPT_VERSION)
from .schemas import SCHEMAS
from .slicer import DeterministicSlicer
from .telemetry import SliceCache, export_sarif

PROMPTS = Path(__file__).resolve().parents[2] / "prompts"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="stackalign", description="Local-first proactive security harness")
    sub = p.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a git repository")
    scan.add_argument("repo", type=Path)
    scan.add_argument("--profile", default="default", help=f"profile name or .json path ({', '.join(list_profiles())})")
    scan.add_argument("--scope", choices=["24h", "staged", "all"], default="24h",
                      help="which files to scan (default: files changed in the last 24h)")
    scan.add_argument("--backend", choices=["rules", "openai"], default="rules",
                      help="rules: deterministic, no model. openai: any OpenAI-compatible server (llama.cpp, vLLM, Ollama)")
    scan.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    scan.add_argument("--model", default="local")
    scan.add_argument("--grammar-mode", choices=["json_schema", "none"], default="json_schema",
                      help="none = grammar-less: embed schema in prompt, validate and retry")
    scan.add_argument("--api-key-env", default="STACKALIGN_API_KEY", help="env var holding the API key (never pass keys as arguments)")
    scan.add_argument("--allow-remote", action="store_true", help="permit a non-loopback endpoint (code leaves this host)")
    scan.add_argument("--heal", action="store_true", help="let the model propose patches; verified ones go to heal/daily-YYYYMMDD")
    scan.add_argument("--verify-cmd", action="append", default=[], metavar="CMD", help="repeatable; overrides the profile")
    scan.add_argument("--output-dir", type=Path, default=None)
    scan.add_argument("--dry-run", action="store_true", help="list slices only; no rules, no model")
    sch = sub.add_parser("schemas", help="Print the state schemas")
    sch.add_argument("name", nargs="?", choices=list(SCHEMAS))
    sub.add_parser("profiles", help="List built-in profiles")
    return p


def _role_prompts() -> dict:
    def rd(n: str) -> str:
        try:
            return (PROMPTS / n).read_text(encoding="utf-8")
        except OSError:
            return ""
    sysmsg = rd("system.txt")
    return {
        HarnessState.THREAT_HUNTER: sysmsg + "\n\n" + rd("threat_hunter.txt"),
        HarnessState.SYSTEMS_ANALYST: sysmsg + "\n\n" + rd("systems_analyst.txt"),
        HarnessState.SELF_HEALER: sysmsg + "\n\n" + rd("self_healer.txt"),
    }


def cmd_scan(a: argparse.Namespace) -> int:
    repo = a.repo.resolve()
    if not (repo / ".git").exists():
        print(f"error: {repo} is not a git repository", file=sys.stderr)
        return 2
    try:
        profile = load_profile(a.profile)
    except (FileNotFoundError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out_dir = (a.output_dir or (repo / ".stackalign")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    run_id = now.strftime("daily-%Y%m%d-%H%M%S")
    print(f"[stackalign] run_id={run_id} profile={profile.name} backend={a.backend} scope={a.scope}")

    slicer = DeterministicSlicer(repo)
    pick = {"24h": slicer.get_24h_changed_files, "staged": slicer.get_staged_files, "all": slicer.get_all_files}[a.scope]
    files = pick(exclude=profile.exclude)
    slices = [s for f in files for s in slicer.slice_file(f)]
    print(f"[stackalign] files={len(files)} slices={len(slices)}")
    if a.dry_run:
        for s in slices:
            print(f"  {s.slice_id}  L{s.line_start}-{s.line_end}  {s.sha256[:12]}")
        return 0

    worker = None
    verify = [shlex.split(c) for c in (a.verify_cmd or profile.verify_cmds)]
    gate = PatchVerificationGate(repo, verify) if (a.heal and verify) else None
    if a.heal and gate is None:
        print("error: --heal needs verify commands (--verify-cmd or a profile with verify_cmds)", file=sys.stderr)
        return 2
    if a.backend == "openai":
        from .backends import OpenAICompatibleWorker
        cfg = ModelProcessConfig(model_id=a.model, grammar_mode=a.grammar_mode, state_schemas=state_schemas())
        try:
            worker = OpenAICompatibleWorker(cfg, a.base_url, a.api_key_env, a.allow_remote)
        except HarnessFault as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    elif a.heal:
        print("error: --heal requires --backend openai", file=sys.stderr)
        return 2

    cache = SliceCache(out_dir / "cache.json")
    ver = f"{PROMPT_VERSION}:{a.backend}:{a.model if worker else 'rules'}:{a.grammar_mode}:{profile.name}"
    router = ShiftLeftRouter(worker, _role_prompts(), gate, profile.protected_paths, a.heal,
                             f"heal/daily-{now.strftime('%Y%m%d')}", profile.disabled_rules, profile.context)
    res = router.run(run_id, slices, cache, lambda s: cache.make_key(s.sha256, ver, SCHEMAS["THREAT_HUNTER"]))

    if res.exit_code == 2:
        print(f"[stackalign] HARNESS FAULT: {res.fault}; baseline untouched", file=sys.stderr)
        return 2
    cache.save()
    export_sarif(res.findings, out_dir / "daily_report.sarif")
    (out_dir / "baseline.json").write_text(json.dumps(res.digest, indent=2, sort_keys=True), encoding="utf-8")
    sev = {}
    for f in res.findings:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    print(f"[stackalign] findings={len(res.findings)} {sev} dropped_by_guard={res.dropped} health={res.digest['baseline_health']}")
    for f in res.findings:
        print(f"  {f['severity']:<8} {f['cwe_category']:<8} {f['file']}:{f['line_start']}  {f['systems_impact'][:110]}")
    for r in res.open_risks:
        print(f"  open_risk: {r}")
    print(f"[stackalign] wrote {out_dir/'daily_report.sarif'}")
    return res.exit_code


def main(argv: List[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "schemas":
        print(json.dumps(SCHEMAS[args.name] if args.name else SCHEMAS, indent=2))
        return 0
    if args.command == "profiles":
        print("\n".join(list_profiles()))
        return 0
    return cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
