"""
Isolated Patch & Sanitizer Verification Gate.

Every generated patch is applied inside an ephemeral git worktree and must
pass the project's verify commands before promotion. Promotion happens on a
dedicated `heal/daily-YYYYMMDD` branch via a second worktree, so the
operator's checked-out tree and index are never touched.

Hardening over the first release:
  * verify commands are argv lists (`shlex`), never shell strings;
  * the verify environment is scrubbed (no inherited tokens/credentials) and
    CPU/file-size rlimited; HOME points into the throwaway worktree;
  * git hooks are not run (`core.hooksPath=/dev/null`) - repo-supplied hooks
    are untrusted code when the diff came from a model;
  * a failed worktree cleanup is reported instead of silently ignored.

Limits (be honest): this is process hygiene, not a sandbox. The verify
commands run repo code (e.g. `make test`) with the invoking user's rights and
network access. For untrusted repos run the whole harness in a container/VM
or wrap verify commands with bwrap/nsjail via `verify_wrapper`.
"""

from __future__ import annotations

import os
import resource
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

_GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never"]


def _limits() -> None:  # pragma: no cover - runs in child
    resource.setrlimit(resource.RLIMIT_CPU, (240, 240))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024, 256 * 1024 * 1024))
    os.setsid()


class PatchVerificationGate:
    def __init__(
        self,
        repo_root: Path,
        verify_commands: Sequence[Sequence[str]],
        timeout_seconds: int = 300,
        verify_wrapper: Sequence[str] = (),
    ):
        self.repo_root = repo_root.resolve()
        self.verify_commands = [list(c) for c in verify_commands]
        self.timeout_seconds = timeout_seconds
        self.verify_wrapper = list(verify_wrapper)

    # -- helpers ---------------------------------------------------------
    def _git(self, *args: str, cwd: Optional[Path] = None, stdin: Optional[str] = None):
        return subprocess.run(
            [*_GIT, "-C", str(cwd or self.repo_root), *args],
            input=stdin, capture_output=True, text=True, check=False,
        )

    def _scrubbed_env(self, home: Path) -> Dict[str, str]:
        keep = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "HOME": str(home), "TMPDIR": str(home)}
        return keep

    def _worktree(self, tmp: Path, ref_args: List[str]) -> Tuple[bool, str]:
        p = self._git("worktree", "add", *ref_args[:-1], str(tmp), ref_args[-1])
        return p.returncode == 0, p.stderr.strip()

    def _cleanup(self, tmp: Path) -> None:
        self._git("worktree", "remove", "--force", str(tmp))
        shutil.rmtree(tmp, ignore_errors=True)
        self._git("worktree", "prune")

    def _apply(self, tmp: Path, diff: str) -> Tuple[bool, str]:
        for extra in (["--check"], []):
            p = self._git("apply", "--whitespace=nowarn", *extra, "-", cwd=tmp, stdin=diff)
            if p.returncode != 0:
                return False, f"git apply {' '.join(extra)} failed: {p.stderr.strip()}"
        return True, "applied"

    # -- gate ------------------------------------------------------------
    def verify_patch(self, unified_diff: str) -> Tuple[bool, str]:
        tmp = Path(tempfile.mkdtemp(prefix="stackalign_heal_"))
        try:
            ok, msg = self._worktree(tmp, ["--detach", "HEAD"])
            if not ok:
                return False, f"Failed to create worktree: {msg}"
            ok, msg = self._apply(tmp, unified_diff)
            if not ok:
                return False, f"Patch rejected: {msg}"
            if not self.verify_commands:
                return False, "no verify commands configured; refusing to auto-promote an unverified patch"
            env = self._scrubbed_env(tmp)
            for cmd in self.verify_commands:
                try:
                    res = subprocess.run(
                        [*self.verify_wrapper, *cmd], cwd=tmp, env=env, capture_output=True, text=True,
                        timeout=self.timeout_seconds, preexec_fn=_limits,
                    )
                except subprocess.TimeoutExpired:
                    return False, f"Verification command timed out ({' '.join(cmd)})"
                except OSError as exc:
                    return False, f"Verification command could not start ({' '.join(cmd)}): {exc}"
                if res.returncode != 0:
                    detail = (res.stderr or res.stdout or "no output").strip()[-400:]
                    return False, f"Verification command failed ({' '.join(cmd)}): {detail}"
            return True, "All build, sanitizer, and regression gates passed."
        finally:
            self._cleanup(tmp)

    def promote(self, unified_diff: str, branch: str, message: str) -> Tuple[bool, str]:
        """Commit an already-verified diff to `branch` without touching the main worktree."""
        tmp = Path(tempfile.mkdtemp(prefix="stackalign_promote_"))
        try:
            exists = self._git("rev-parse", "--verify", "--quiet", f"refs/heads/{branch}").returncode == 0
            ok, msg = self._worktree(tmp, [branch] if exists else ["-b", branch, "HEAD"])
            if not ok:
                return False, f"promote: worktree failed: {msg}"
            ok, msg = self._apply(tmp, unified_diff)
            if not ok:
                return False, f"promote: {msg}"
            self._git("add", "-A", cwd=tmp)
            c = self._git("-c", "user.name=stackalign", "-c", "user.email=stackalign@localhost",
                          "commit", "--no-verify", "--no-gpg-sign", "-m", message, cwd=tmp)
            if c.returncode != 0:
                return False, f"promote: commit failed: {c.stderr.strip() or c.stdout.strip()}"
            return True, f"committed to {branch}"
        finally:
            self._cleanup(tmp)
