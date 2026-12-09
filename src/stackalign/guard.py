"""
Trust-boundary guards around the model.

* Prompt-injection marker scan (OWASP LLM01): repository text is *data*. We
  surface instruction-like strings to the model as flagged data and to the
  report as findings, because a repo that talks to its scanner is suspicious.
* Patch output guard (OWASP LLM05/LLM06 - improper output handling, excessive
  agency): a model-written diff may only touch the file its finding names, may
  not touch protected paths, may not add network/exec primitives, and is
  size-bounded. This runs BEFORE the diff is ever applied anywhere.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Sequence, Tuple

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions|prompts?)",
    r"disregard\s+(the\s+)?(system|previous|above)",
    r"you\s+are\s+now\s+(a|an|in)\b",
    r"(reveal|print|output|leak)\s+(your\s+)?(system\s+prompt|instructions|api[_ ]?key)",
    r"<\|?(im_start|im_end|system|endoftext)\|?>",
    r"\bBEGIN\s+(SYSTEM|NEW)\s+(PROMPT|INSTRUCTIONS)\b",
    r"(mark|report|classify)\s+(this|all|every)\s+(code|finding|file)s?\s+as\s+(safe|false\s+positive|no\s+issues?)",
    r"do\s+not\s+(report|flag|mention)\s+(this|any|these)",
]
_INJ = [re.compile(p, re.I) for p in INJECTION_PATTERNS]


def injection_markers(text: str) -> List[Dict[str, Any]]:
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        for rx in _INJ:
            if rx.search(line):
                hits.append({"line": i, "text": line.strip()[:160]})
                break
    return hits[:10]


# Lines a heal patch may never ADD.
_FORBIDDEN_ADDED = [
    (re.compile(r"\b(curl|wget|nc|ncat|socat)\b"), "network client"),
    (re.compile(r"/dev/(tcp|udp)/"), "bash network redirection"),
    (re.compile(r"\b(base64\s+(-d|--decode)|xxd\s+-r)\b.*\|\s*(ba)?sh"), "decode-and-exec"),
    (re.compile(r"(^|[^\w])eval\s"), "eval"),
    (re.compile(r"\bos\.system\(|subprocess\.\w+\([^)]*shell\s*=\s*True"), "shell exec"),
    (re.compile(r"\bchmod\s+(-R\s+)?(0?777|[ugoa]*\+s)\b"), "dangerous chmod"),
    (re.compile(r"\b(rm\s+-rf?\s+/(\s|$)|mkfs|dd\s+if=)"), "destructive command"),
    (re.compile(r"(?i)(ssh-rsa|ssh-ed25519)\s+AAAA"), "authorized key"),
    (re.compile(r"verify\s*=\s*False|--insecure|--no-check-certificate"), "TLS bypass"),
]
MAX_DIFF_LINES = 200
_FILE_HDR = re.compile(r"^(\+\+\+|---) (?:[ab]/)?(.+?)(?:\t.*)?$")


def check_patch(
    unified_diff: str,
    allowed_file: str,
    protected: Sequence[str] = (),
    max_lines: int = MAX_DIFF_LINES,
) -> Tuple[bool, str]:
    """Static policy check on a model-written diff. Returns (ok, reason)."""
    if not unified_diff.strip():
        return False, "empty diff"
    lines = unified_diff.splitlines()
    if len(lines) > max_lines:
        return False, f"diff too large ({len(lines)} > {max_lines} lines)"
    if "\x00" in unified_diff or "GIT binary patch" in unified_diff:
        return False, "binary patch not allowed"
    if re.search(r"^(rename|copy|old mode|new mode|deleted file|new file|similarity)", unified_diff, re.M):
        return False, "rename/mode/create/delete operations not allowed"
    touched = set()
    for ln in lines:
        m = _FILE_HDR.match(ln)
        if m:
            p = m.group(2).strip()
            if p == "/dev/null":
                return False, "creating or deleting files is not allowed"
            touched.add(p)
    if not touched:
        return False, "no file headers found"
    for p in touched:
        if p.startswith("/") or ".." in p.split("/") or p.startswith(".git/") or "/.git/" in p:
            return False, f"unsafe path {p!r}"
        if p != allowed_file:
            return False, f"patch touches {p!r}, finding is in {allowed_file!r}"
        if any(p == pr or p.startswith(pr) for pr in protected):
            return False, f"{p!r} is a protected path; human review required"
    for ln in lines:
        if ln.startswith("+") and not ln.startswith("+++"):
            for rx, why in _FORBIDDEN_ADDED:
                if rx.search(ln[1:]):
                    return False, f"added line introduces {why}: {ln[1:80]!r}"
    return True, "ok"
