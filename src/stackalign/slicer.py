"""
Pre-LLM Delta & Slice Extractor (Python + Bash/POSIX shell).

Never pass raw repositories into a model. This deterministic pre-pass selects
files (24h delta, staged, or the full tracked tree), splits them into bounded
function-level slices, computes SHA-256 slice hashes for cache hits, and
always emits a ``__toplevel__`` slice so code outside any function (the bulk
of many shell scripts) is not silently skipped.

Fixes over the first release: the 24h delta no longer depends on a reflog
(`@{24.hours.ago}` fails on fresh/shallow clones), shell scripts are sliced,
extension-less executables are recognised by shebang, and class bodies no
longer produce overlapping duplicate slices.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 512 * 1024


@dataclass(frozen=True)
class CodeSlice:
    slice_id: str
    file_path: str
    line_start: int
    line_end: int
    sha256: str
    source: str
    lang: str = "text"


def detect_lang(path: Path) -> Optional[str]:
    """Return 'py', 'sh' or None. Recognises shebangs for extension-less files."""
    suf = path.suffix.lower()
    if suf == ".py":
        return "py"
    if suf in (".sh", ".bash"):
        return "sh"
    if suf == "":
        try:
            with path.open("rb") as fh:
                first = fh.readline(200).decode("utf-8", "ignore")
        except OSError:
            return None
        if first.startswith("#!"):
            if "python" in first:
                return "py"
            if re.search(r"\b(ba|z|da|k)?sh\b", first):
                return "sh"
    return None


def _digest(rel: str, start: int, text: str) -> str:
    return hashlib.sha256(f"{rel}:{start}:{text}".encode("utf-8")).hexdigest()


_SH_FUNC = re.compile(
    r"^(?P<indent>[ \t]*)(?:function[ \t]+)?(?P<name>[A-Za-z_][\w:.\-]*)[ \t]*(?:\([ \t]*\))?[ \t]*\{?[ \t]*(?:#.*)?$"
)
_SH_FUNC_STRICT = re.compile(
    r"^(?P<indent>[ \t]*)(?:function[ \t]+(?P<n1>[A-Za-z_][\w:.\-]*)[ \t]*(?:\([ \t]*\))?|(?P<n2>[A-Za-z_][\w:.\-]*)[ \t]*\([ \t]*\))[ \t]*\{?[ \t]*(?:#.*)?$"
)


class DeterministicSlicer:
    """Extracts bounded slices and git deltas prior to model startup."""

    def __init__(self, repo_root: Path):
        self.repo_root = repo_root.resolve()

    # ---- file selection -------------------------------------------------
    def _git_lines(self, *args: str) -> List[str]:
        proc = subprocess.run(
            ["git", "-C", str(self.repo_root), *args],
            capture_output=True, text=True, check=False,
        )
        return [l.strip() for l in proc.stdout.splitlines() if l.strip()]

    def _resolve(self, rels: Sequence[str], exclude: Sequence[str]) -> List[Path]:
        out: List[Path] = []
        for rel in sorted(set(rels)):
            if any(fnmatch.fnmatch(rel, g) or rel.startswith(g) for g in exclude):
                continue
            full = (self.repo_root / rel)
            if full.is_symlink():  # never follow symlinks out of the repo
                continue
            full = full.resolve()
            try:
                full.relative_to(self.repo_root)
            except ValueError:
                continue
            if full.is_file() and full.stat().st_size <= MAX_FILE_BYTES and detect_lang(full):
                out.append(full)
        return out

    def get_24h_changed_files(self, exclude: Sequence[str] = ()) -> List[Path]:
        rels = self._git_lines("log", "--since=24.hours", "--name-only", "--pretty=format:")
        rels += self._git_lines("diff", "--name-only", "HEAD")  # uncommitted edits
        return self._resolve(rels, exclude)

    def get_staged_files(self, exclude: Sequence[str] = ()) -> List[Path]:
        return self._resolve(self._git_lines("diff", "--cached", "--name-only"), exclude)

    def get_all_files(self, exclude: Sequence[str] = ()) -> List[Path]:
        return self._resolve(self._git_lines("ls-files"), exclude)

    # ---- slicing --------------------------------------------------------
    def slice_file(self, file_path: Path) -> List[CodeSlice]:
        lang = detect_lang(file_path)
        if lang == "py":
            return self.slice_python_file(file_path)
        if lang == "sh":
            return self.slice_shell_file(file_path)
        return []

    def _mk(self, rel, name, start, end, lines, lang) -> CodeSlice:
        snippet = "\n".join(lines[start - 1:end])
        return CodeSlice(f"{rel}::{name}:{start}", rel, start, end, _digest(rel, start, snippet), snippet, lang)

    def _toplevel(self, rel, lines, covered: List[Tuple[int, int]], lang) -> List[CodeSlice]:
        """Everything outside function slices; covered lines blanked so line numbers stay true."""
        blank = set()
        for a, b in covered:
            blank.update(range(a, b + 1))
        kept = ["" if (i + 1) in blank else l for i, l in enumerate(lines)]
        if not any(l.strip() for l in kept):
            return []
        text = "\n".join(kept)
        return [CodeSlice(f"{rel}::__toplevel__:1", rel, 1, max(len(lines), 1),
                          _digest(rel, 1, text), text, lang)]

    def slice_python_file(self, file_path: Path) -> List[CodeSlice]:
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        lines = raw.splitlines()
        rel = str(file_path.relative_to(self.repo_root))
        try:
            tree = ast.parse(raw, filename=str(file_path))
        except SyntaxError:
            return [CodeSlice(f"{rel}::__file__:1", rel, 1, len(lines) or 1,
                              _digest(rel, 1, raw), raw, "py")]

        funcs: List[Tuple[int, int, str]] = []

        def visit(node, prefix=""):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.ClassDef):
                    visit(child, f"{prefix}{child.name}.")
                elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                    funcs.append((start, child.end_lineno or child.lineno, f"{prefix}{child.name}"))
                else:
                    visit(child, prefix)

        visit(tree)
        slices = [self._mk(rel, n, a, b, lines, "py") for a, b, n in sorted(funcs)]
        slices += self._toplevel(rel, lines, [(a, b) for a, b, _ in funcs], "py")
        return slices

    def slice_shell_file(self, file_path: Path) -> List[CodeSlice]:
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        lines = raw.splitlines()
        rel = str(file_path.relative_to(self.repo_root))
        funcs: List[Tuple[int, int, str]] = []
        i = 0
        while i < len(lines):
            m = _SH_FUNC_STRICT.match(lines[i])
            if m and not lines[i].lstrip().startswith("#"):
                name = m.group("n1") or m.group("n2")
                indent = m.group("indent")
                end = None
                for j in range(i + 1, len(lines)):
                    if re.match(rf"^{re.escape(indent)}\}}[ \t]*(?:#.*)?$", lines[j]):
                        end = j
                        break
                if lines[i].rstrip().endswith("}") and "{" in lines[i]:
                    end = i  # one-liner: f() { ...; }
                if end is not None:
                    funcs.append((i + 1, end + 1, name))
                    i = end + 1
                    continue
            i += 1
        slices = [self._mk(rel, n, a, b, lines, "sh") for a, b, n in funcs]
        slices += self._toplevel(rel, lines, [(a, b) for a, b, _ in funcs], "sh")
        return slices

    def slice_changed_python(self) -> List[CodeSlice]:
        out: List[CodeSlice] = []
        for f in self.get_24h_changed_files():
            if detect_lang(f) == "py":
                out.extend(self.slice_python_file(f))
        return out
