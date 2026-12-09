#!/usr/bin/env python3
"""
Minimal illustration of wiring a concrete ModelWorkerProcess and running
the router. Replace the stub _execute_constrained_call with your real
backend (llama.cpp, vLLM structured outputs, Outlines, etc.).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from stackalign.router import (
    HarnessState,
    ModelProcessConfig,
    ModelWorkerProcess,
    ShiftLeftRouter,
    TaskEnvelope,
)
from stackalign.schemas import SCHEMAS


class StubWorker(ModelWorkerProcess):
    """Returns empty but schema-valid payloads so the state machine can exercise."""

    def _execute_constrained_call(self, **kwargs: Any) -> str:
        state = None
        # The real implementation would inspect the schema / system_role.
        # Here we just emit the minimal valid object for SURFACE_MAP so the
        # router can terminate cleanly.
        return json.dumps({"entry_points": []})


def main() -> None:
    # Map schemas to states (SURFACE_MAP uses a simplified contract here)
    state_schemas = {
        HarnessState.SURFACE_MAP: {
            "type": "object",
            "additionalProperties": False,
            "required": ["entry_points"],
            "properties": {
                "entry_points": {
                    "type": "array",
                    "items": {"type": "object"},
                }
            },
        },
        HarnessState.TAINT_TRACE: SCHEMAS["THREAT_HUNTER"],
        HarnessState.VERIFY_GATE: SCHEMAS["SYSTEMS_ANALYST"],
        HarnessState.PATCH_GEN: SCHEMAS["SELF_HEALER"],
    }

    config = ModelProcessConfig(
        model_id="stub-5b-moe",
        temperature=0.0,
        seed=42,
        state_schemas=state_schemas,
    )
    worker = StubWorker(config)

    role_prompts = {
        HarnessState.SURFACE_MAP: "Map entry points only.",
        HarnessState.TAINT_TRACE: Path("prompts/threat_hunter.txt").read_text(),
        HarnessState.VERIFY_GATE: Path("prompts/systems_analyst.txt").read_text(),
        HarnessState.PATCH_GEN: Path("prompts/self_healer.txt").read_text(),
    }

    router = ShiftLeftRouter(worker, role_prompts)
    exit_code = router.bootstrap_and_run(
        run_id="example-001",
        ast_manifest={"files": [], "symbols": []},
    )
    print(f"Router finished with exit code {exit_code}")
    print(f"Confirmed findings: {len(router.confirmed_findings)}")


if __name__ == "__main__":
    main()
