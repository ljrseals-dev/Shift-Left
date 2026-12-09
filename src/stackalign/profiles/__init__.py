"""Per-project profiles: what to scan, what the healer may never touch, how to verify."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

_DIR = Path(__file__).parent


@dataclass(frozen=True)
class Profile:
    name: str
    description: str = ""
    exclude: List[str] = field(default_factory=list)
    disabled_rules: List[str] = field(default_factory=list)
    verify_cmds: List[str] = field(default_factory=list)
    protected_paths: List[str] = field(default_factory=list)
    context: str = ""


def load_profile(name_or_path: str) -> Profile:
    p = Path(name_or_path)
    if not (p.suffix == ".json" and p.is_file()):
        p = _DIR / f"{name_or_path}.json"
    if not p.is_file():
        raise FileNotFoundError(f"unknown profile {name_or_path!r}")
    data = json.loads(p.read_text(encoding="utf-8"))
    return Profile(**{k: v for k, v in data.items() if k in Profile.__dataclass_fields__})


def list_profiles() -> List[str]:
    return sorted(f.stem for f in _DIR.glob("*.json"))
