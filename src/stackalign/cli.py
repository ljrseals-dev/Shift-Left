"""Command-line entry point for the Shift-Left Proactive Security harness."""

from __future__ import annotations

import argparse
import hashlib
import datetime as dt
import json
import shlex
import sys
from functools import lru_cache
from pathlib import Path
from typing import List

from .profiles import list_profiles, load_profile
from .router import (
    HarnessFault,
    HarnessState,
    ModelProcessConfig,
    ShiftLeftRouter,
    state_schemas,
    PROMPT_VERSION,
)
from .schemas import SCHEMAS
from .slicer import DeterministicSlicer
from .telemetry import SliceCache, export_sarif

# Prefer the editable-checkout prompt directory, then the packaged copy. This
# keeps prompt edits data-only while making built wheels self-contained.
_SOURCE_PROMPTS = Path(__file__).resolve().parents[2] / "prompts"
_PACKAGED_PROMPTS = Path(__file__).resolve().parent / "prompts"
PROMPTS = _SOURCE_PROMPTS if _SOURCE_PROMPTS.is_dir() else _PACKAGED_PROMPTS


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="stackalign",
        description="Local-first proactive security harness",
    )
    sub = p.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a git repository")
    scan.add_argument("repo", type=Path)
    scan.add_argument(
        "--profile",
        default="default",
        help=f"profile name or .json path ({', '.join(list_profiles())})",
    )
    scan.add_argument(
        "--scope",
        choices=["24h", "staged", "all"],
        default="24h",
        help="which files to scan (default: files changed in the last 24h)",
    )
    scan.add_argument(
        "--backend",
        choices=["rules", "openai"],
        default="rules",
        help="rules: deterministic, no model; openai: local OpenAI-compatible server",
    )
    scan.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    scan.add_argument("--model", default="local")
    scan.add_argument(
        "--grammar-mode",
        choices=["json_schema", "none"],
        default="json_schema",
    )
    scan.add_argument(
        "--api-key-env",
        default="STACKALIGN_API_KEY",
        help="environment variable holding the API key (never pass keys as arguments)",
    )
    scan.add_argument(
        "--allow-remote",
        action="store_true",
        help="permit a non-loopback endpoint (source code will leave this host)",
    )
    scan.add_argument(
        "--heal",
        action="store_true",
        help="allow model-proposed patches through the verification gate",
    )
    scan.add_argument(
        "--verify-cmd",
        action="append",
        default=[],
        metavar="CMD",
        help="repeatable; overrides profile verification commands",
    )
    scan.add_argument("--output-dir", type=Path, default=None)
    scan.add_argument("--approve-patch", action="append", default=[], metavar="FINDING_ID=PATCH_SHA256", help="explicitly approve one exact verified patch digest; repeat as needed")
    scan.add_argument(
        "--dry-run",
        action="store_true",
        help="list slices only; do not run rules or model inference",
    )
    sch = sub.add_parser("schemas", help="Print the state schemas")
    sch.add_argument("name", nargs="?", choices=list(SCHEMAS))
    sub.add_parser("profiles", help="List built-in profiles")
    return p


@lru_cache(maxsize=1)
def _role_prompts() -> dict:
    """Load all role prompts once per process; missing files fail closed."""
    names = {
        HarnessState.THREAT_HUNTER: "threat_hunter.txt",
        HarnessState.SYSTEMS_ANALYST: "systems_analyst.txt",
        HarnessState.SELF_HEALER: "self_healer.txt",
        HarnessState.DAILY_DIGEST: "daily_digest.txt",
    }
    try:
        system = (PROMPTS / "system.txt").read_text(encoding="utf-8")
        prompts = {
            state: system + "\n\n" + (PROMPTS / filename).read_text(encoding="utf-8")
            for state, filename in names.items()
        }
    except OSError as exc:
        raise HarnessFault(f"required prompt file unavailable in {PROMPTS}: {exc}") from exc
    return prompts


def cmd_scan(a: argparse.Namespace) -> int:
    repo = a.repo.expanduser().resolve()
    # Worktrees use a .git *file*, not a directory. Accept both forms.
    if not repo.is_dir() or not (repo / ".git").exists():
        print(f"error: {repo} is not a git repository", file=sys.stderr)
        return 2
    try:
        profile = load_profile(a.profile)
        role_prompts = _role_prompts()
        out_dir = (a.output_dir or (repo / ".stackalign")).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        now = dt.datetime.now(dt.timezone.utc)
        run_id = now.strftime("daily-%Y%m%d-%H%M%S")
        print(
            f"[stackalign] run_id={run_id} profile={profile.name} "
            f"backend={a.backend} scope={a.scope}"
        )

        slicer = DeterministicSlicer(repo)
        pick = {
            "24h": slicer.get_24h_changed_files,
            "staged": slicer.get_staged_files,
            "all": slicer.get_all_files,
        }[a.scope]
        files = pick(exclude=profile.exclude)
        slices = [sl for path in files for sl in slicer.slice_file(path)]
        print(f"[stackalign] files={len(files)} slices={len(slices)}")
        if a.dry_run:
            for sl in slices:
                print(
                    f"  {sl.slice_id}  L{sl.line_start}-{sl.line_end}  "
                    f"{sl.sha256[:12]}"
                )
            return 0

        verify = [shlex.split(command) for command in (a.verify_cmd or profile.verify_cmds)]
        if any(not command for command in verify):
            raise ValueError("--verify-cmd cannot be empty")
        gate = None
        if a.heal:
            if a.backend != "openai":
                raise ValueError("--heal requires --backend openai")
            if not verify:
                raise ValueError(
                    "--heal needs verification commands (--verify-cmd or profile verify_cmds)"
                )
            from .healing_gate import PatchVerificationGate

            gate = PatchVerificationGate(repo, verify)

        worker = None
        if a.backend == "openai":
            from .backends import OpenAICompatibleWorker

            config = ModelProcessConfig(
                model_id=a.model,
                grammar_mode=a.grammar_mode,
                state_schemas=state_schemas(),
            )
            worker = OpenAICompatibleWorker(
                config, a.base_url, a.api_key_env, a.allow_remote
            )

        cache = SliceCache(out_dir / "cache.json")
        prompt_bundle = {state.name: prompt for state, prompt in role_prompts.items()}
        cache_version = hashlib.sha256(json.dumps({
            "prompts": prompt_bundle,
            "backend": a.backend,
            "model": a.model if worker else "rules",
            "grammar_mode": a.grammar_mode,
            "profile": profile.name,
            "prompt_version": PROMPT_VERSION,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        approvals = {}
        for item in a.approve_patch:
            if "=" not in item:
                raise ValueError("--approve-patch must be FINDING_ID=PATCH_SHA256")
            finding_id, patch_hash = item.split("=", 1)
            if not finding_id or len(patch_hash) != 64 or any(ch not in "0123456789abcdef" for ch in patch_hash.lower()):
                raise ValueError("approval requires a finding ID and 64-character SHA-256 digest")
            approvals[finding_id] = patch_hash.lower()
        router = ShiftLeftRouter(
            worker,
            role_prompts,
            gate,
            profile.protected_paths,
            a.heal,
            f"heal/daily-{now.strftime('%Y%m%d')}",
            profile.disabled_rules,
            profile.context,
            out_dir / "pending_signoff.json",
            approvals,
        )
        result = router.run(
            run_id,
            slices,
            cache,
            lambda sl: cache.make_key(
                sl.sha256, cache_version, SCHEMAS["THREAT_HUNTER"]
            ),
        )
        if result.exit_code == 2:
            print(
                f"[stackalign] HARNESS FAULT: {result.fault}; baseline untouched",
                file=sys.stderr,
            )
            return 2

        cache.save()
        export_sarif(result.findings, out_dir / "daily_report.sarif")
        (out_dir / "baseline.json").write_text(
            json.dumps(result.digest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        severity_counts = {}
        for finding in result.findings:
            severity = finding["severity"]
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        print(
            f"[stackalign] findings={len(result.findings)} "
            f"{severity_counts} dropped_by_guard={result.dropped} "
            f"health={result.digest['baseline_health']}"
        )
        for finding in result.findings:
            print(
                f"  {finding['severity']:<8} {finding['cwe_category']:<8} "
                f"{finding['file']}:{finding['line_start']}  "
                f"{finding['systems_impact'][:110]}"
            )
        for risk in result.open_risks:
            print(f"  open_risk: {risk}")
        print(f"[stackalign] wrote {out_dir / 'daily_report.sarif'}")
        return result.exit_code
    except (HarnessFault, OSError, ValueError, TypeError, KeyError) as exc:
        print(f"[stackalign] HARNESS FAULT: {exc}", file=sys.stderr)
        return 2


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
    raise SystemExit(main())
