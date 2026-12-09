"""Shift-Left Proactive Security - local-first deterministic proactive security harness."""

__version__ = "2.0.0"

from .schemas import SCHEMAS
from .validate import validate
from .slicer import CodeSlice, DeterministicSlicer
from .healing_gate import PatchVerificationGate
from .telemetry import export_sarif
from .router import (HarnessFault, HarnessState, ModelProcessConfig, ModelWorkerProcess,
                     SchemaViolation, ShiftLeftRouter, TaskEnvelope)

__all__ = ["SCHEMAS", "validate", "CodeSlice", "DeterministicSlicer", "PatchVerificationGate",
           "export_sarif", "HarnessFault", "HarnessState", "ModelProcessConfig", "ModelWorkerProcess",
           "SchemaViolation", "ShiftLeftRouter", "TaskEnvelope"]
