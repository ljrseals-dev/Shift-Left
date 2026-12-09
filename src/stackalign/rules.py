"""
Deterministic, offline rule pack for Bash and Python.

Two jobs:
  1. Works with *no model at all* (`--backend rules`), so the tool is useful
     on day one and in air-gapped CI.
  2. Feeds `static_hints` to the model's THREAT_HUNTER state so the model
     triages concrete evidence instead of free-associating over raw code.

Rules are line-oriented heuristics: they produce *candidates* that need
triage, not proof. Suppress a reviewed line with `# sa-ignore: <RULE_ID>`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Match, Optional, Pattern, Sequence

from .slicer import CodeSlice


@dataclass(frozen=True)
class Rule:
    rule_id: str
    langs: Sequence[str]
    pattern: Pattern[str]
    cwe: str
    severity: str
    message: str
    unless: Optional[Pattern[str]] = None
    # Slice-aware suppression: called with (regex match, slice source); True => benign.
    benign: Optional[Callable[[Match[str], str], bool]] = None


def _rm_target_is_safe(m: Match[str], src: str) -> bool:
    """rm -rf "$v": benign when v comes from mktemp, or is a variable plus a literal suffix/subpath."""
    v = re.escape(m.group("var"))
    return bool(re.search(rf"\b{v}=[^\n]*mktemp", src)
                or re.search(rf"\b{v}=[\"']?\$\{{?\w+\}}?[./][\w.\-/]+[\"']?\s*$", src, re.M)
                or re.search(rf"\b{v}=[\"']?\$\{{?\w+\}}?[./][\w.\-/]+[\"']?\s*(;|#)", src))


def _urlopen_arg_is_request(m: Match[str], src: str) -> bool:
    return bool(re.search(rf"\b{re.escape(m.group('var'))}\s*=\s*(urllib\.request\.)?Request\(", src))


def _r(rid, langs, pat, cwe, sev, msg, unless=None, benign=None) -> Rule:
    return Rule(rid, langs, re.compile(pat), cwe, sev, msg, re.compile(unless) if unless else None, benign)


RULES: List[Rule] = [
    # ---- Bash ----------------------------------------------------------
    _r("SH-EVAL", ("sh",), r"(^|[;&|(]\s*|\s)eval\s+[\"'$`\w]", "CWE-95", "High",
       "eval of dynamic data enables command injection; use arrays / printf %q / case allowlists."),
    _r("SH-PIPE-EXEC", ("sh",), r"\b(curl|wget)\b[^#\n]*\|\s*(sudo\s+)?(ba|da|z)?sh\b", "CWE-494", "High",
       "Downloaded code piped to a shell without integrity verification."),
    _r("SH-SHELL-C-INTERP", ("sh",), r"\b(ba|da)?sh\s+-c\s+(\"[^\"]*\$|'[^']*'\s*\S*\$)", "CWE-78", "High",
       "sh -c with interpolated variables re-parses data as code; pass values as positional args."),
    _r("SH-TLS-OFF", ("sh",), r"(\bcurl\b[^#\n]*\s(-k|--insecure)\b|--no-check-certificate|GIT_SSL_NO_VERIFY|sslverify\s*=\s*(0|false))", "CWE-295", "High",
       "TLS certificate verification disabled."),
    _r("SH-CHMOD-WORLD", ("sh",), r"\bchmod\s+(-R\s+)?(0?777|a\+[rwx]*w|o\+[rwx]*w|666)\b", "CWE-732", "Medium",
       "World-writable permissions."),
    _r("SH-TMP-FIXED", ("sh",), r"(>|>>|tee\s+|touch\s+|mkdir\s+(-p\s+)?)\s*[\"']?/tmp/[A-Za-z_.\-$]", "CWE-377", "Medium",
       "Predictable /tmp path (symlink/race attacks); use mktemp.",
       unless=r"mktemp|/tmp/\.?stackalign-test"),
    _r("SH-RM-UNGUARDED", ("sh",), r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*f?\s+(--\s+)?[\"']?\$\{?(?P<var>[A-Za-z_]\w*)\}?[\"']?(/|\s|;|$)", "CWE-73", "Low",
       "Recursive delete of a variable of unknown provenance; guard with ${VAR:?} and a path allowlist.",
       unless=r"\$\{[A-Za-z_]\w*:\?|^\s*printf\b", benign=_rm_target_is_safe),
    _r("SH-SECRET-ARGV", ("sh",), r"(--password[= ]|-p[\"']?\$\{?[A-Za-z_]|--passwd|--secret[= ]|--token[= ])\S*\$", "CWE-214", "High",
       "Secret passed in process arguments (visible via /proc and ps); use a 0600 file or stdin."),
    _r("SH-SOURCE-DYNAMIC", ("sh",), r"^\s*(source|\.)\s+[\"']?\$\{?[A-Za-z_]", "CWE-829", "Medium",
       "Sourcing a path built from a variable executes whatever it points to; validate owner/mode/location.",
       unless=r"(SCRIPT_DIR|STACKALIGN_(ROOT|LIB)|BASH_SOURCE|_lib_dir|LIB_DIR|\$\{?(SA_)?(ROOT|DIR)\b)"),
    _r("SH-PATH-RELATIVE", ("sh",), r"^\s*(export\s+)?PATH=[\"']?(\.|:|[^\"'\s]*::|[^\"'\s]*:\.?:?[\"']?$)", "CWE-426", "High",
       "PATH contains '.', or an empty component; command hijack risk when run privileged."),
    _r("SH-TRUST-ENV", ("sh",), r"^\s*:\s+\"\$\{[A-Z_]*(TRUST|KEYRING|PUBKEY|FPR|CA_BUNDLE|INSTALL_DIR|SIGNING)[A-Z_]*:?=", "CWE-15", "Medium",
       "Trust anchor / install target defaults can be overridden from the environment; when run as root "
       "(sudo env_keep, service units) a caller can redirect signature checks or recursive deletes. "
       "Ignore the override when EUID=0 or require root-owned, non-symlink, mode<=0644 paths."),
    _r("SH-CURL-NOTIMEOUT", ("sh",), r"\bcurl\b(?![^#\n]*(--max-time|-m\s*\d|--connect-timeout))[^#\n]*https?://", "CWE-400", "Low",
       "curl without a timeout can hang the whole run."),
    # ---- Python --------------------------------------------------------
    _r("PY-SHELL-TRUE", ("py",), r"subprocess\.\w+\([^#\n]*shell\s*=\s*True|\bos\.(system|popen)\(", "CWE-78", "High",
       "Shell execution of a command string; pass an argument list with shell=False."),
    _r("PY-EVAL-EXEC", ("py",), r"(?<![\w.])(eval|exec)\s*\(", "CWE-95", "High",
       "eval/exec on dynamic data."),
    _r("PY-UNSAFE-DESER", ("py",), r"\b(pickle|cPickle|marshal|shelve)\.loads?\(|\byaml\.load\((?![^)]*Loader\s*=\s*(yaml\.)?(Safe|CSafe)Loader)(?![^)]*SafeLoader)", "CWE-502", "High",
       "Unsafe deserialisation of untrusted data."),
    _r("PY-TLS-OFF", ("py",), r"verify\s*=\s*False|_create_unverified_context|CERT_NONE", "CWE-295", "High",
       "TLS verification disabled."),
    _r("PY-TEMPFILE-MKTEMP", ("py",), r"\btempfile\.mktemp\(", "CWE-377", "Medium",
       "tempfile.mktemp is race-prone; use NamedTemporaryFile/mkstemp."),
    _r("PY-ARCHIVE-EXTRACT", ("py",), r"\.extractall\((?![^)]*filter\s*=)", "CWE-22", "High",
       "Archive extraction without a path filter permits traversal outside the target directory."),
    _r("PY-HARDCODED-SECRET", ("py",), r"(?i)\b(api[_-]?key|secret|passwd|password|token)\b\s*=\s*[\"'][A-Za-z0-9_\-+/=]{16,}[\"']", "CWE-798", "High",
       "Hard-coded credential."),
    _r("PY-HTTP-NOTIMEOUT", ("py",), r"\b(requests|httpx)\.(get|post|put|delete|request)\((?![^)]*timeout\s*=)", "CWE-400", "Low",
       "HTTP call without timeout."),
    _r("PY-URLOPEN-DYNAMIC", ("py",), r"urllib\.request\.urlopen\(\s*(?![\"'])(?P<var>\w+)", "CWE-918", "Medium",
       "urlopen on a non-literal URL also accepts file:// and custom schemes; validate scheme and host.",
       unless=r"urlopen\(\s*(urllib\.request\.)?Request\(", benign=_urlopen_arg_is_request),
    _r("PY-BIND-ALL", ("py", "sh"), r"[\"']0\.0\.0\.0[\"']|--host[= ]0\.0\.0\.0|listen\s+0\.0\.0\.0", "CWE-1327", "Medium",
       "Service bound to all interfaces; bind loopback unless exposure is intended."),
]

_IGNORE = re.compile(r"sa-ignore:\s*([A-Z0-9_,\- ]+)")
_COMMENT_ONLY = {"sh": re.compile(r"^\s*#"), "py": re.compile(r"^\s*#")}


def scan_slice(sl: CodeSlice, disabled: Sequence[str] = ()) -> List[Dict[str, Any]]:
    """Return THREAT_HUNTER-shaped candidates (ids CAND-001..) for one slice."""
    out: List[Dict[str, Any]] = []
    for offset, line in enumerate(sl.source.splitlines()):
        if not line.strip() or _COMMENT_ONLY.get(sl.lang, re.compile("$^")).match(line):
            continue
        ign = _IGNORE.search(line)
        ignored = {x.strip() for x in ign.group(1).split(",")} if ign else set()
        for rule in RULES:
            if sl.lang not in rule.langs or rule.rule_id in disabled or rule.rule_id in ignored:
                continue
            m = rule.pattern.search(line)
            if m and not (rule.unless and rule.unless.search(line)) and not (rule.benign and rule.benign(m, sl.source)):
                n = len(out) + 1
                if n > 25:
                    return out
                lineno = sl.line_start + offset  # toplevel slices keep true numbering (line_start == 1)
                out.append({
                    "id": f"CAND-{n:03d}",
                    "file": sl.file_path,
                    "line_start": lineno,
                    "line_end": lineno,
                    "cwe_category": rule.cwe,
                    "severity": rule.severity,
                    "evidence": f"[{rule.rule_id}] {rule.message} :: {line.strip()[:300]}",
                })
    return out
