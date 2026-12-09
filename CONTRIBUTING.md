# Contributing to Shift-Left Proactive Security

Thank you for interest in improving the harness.

## Design invariants (do not break)

1. **Constrained decoding only** — every agent state must have a strict JSON Schema; free-form text is forbidden.
2. **Deterministic pre-pass** — never feed an unindexed repository to the model. Always slice first.
3. **Isolated verification** — patches may only be promoted after an ephemeral worktree + build/test/sanitizer gate passes.
4. **Local-first** — no mandatory external telemetry. Cache and SARIF live under `.stackalign/`.
5. **Defensive only** — agents must never emit exploit payloads or destructive commands.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
ruff check src tests
```

## Adding a new agent state

1. Define a new entry in `src/stackalign/schemas.py`.
2. Add a corresponding prompt under `prompts/`.
3. Extend `HarnessState` and the `_route_transition` method in `router.py`.
4. Register the schema on the `ModelProcessConfig`.
5. Add a unit test that validates the schema is JSON-serializable and contains the expected required fields.
