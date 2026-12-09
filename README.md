# Shift-Left Pro-active Security (v2.0)

A **local-first, router-owned, schema-bound security harness**. The LLM is a *stateless compute kernel* inside a
deterministic state machine: it never picks the next step, never calls tools, never talks to another agent, and
everything it returns is re-validated and policy-checked before anything acts on it.

Built for [`StackAlign`](https://github.com/ljrseals-dev/StackAlign) (privileged Bash host admin) and
[`5-senses`](https://github.com/ljrseals-dev/5-senses) (local classical-AI engine) via **profiles**, and usable on any
Bash/Python repo.

> **What this is not:** it does not ship model weights and does not train a model. You bring any local
> OpenAI-compatible server (llama.cpp, vLLM, Ollama, LM Studio). Without a model, `--backend rules` still runs the
> deterministic rule pack.

## Pipeline

```
 git delta / tree ─► Slicer (py+bash, SHA-256) ─► cache ─► THREAT_HUNTER ─► SYSTEMS_ANALYST ─► SELF_HEALER
                                                    │            ▲ static_hints + injection flags       │
                                                    │                                                   ▼
                       SARIF 2.1.0 ◄── DAILY_DIGEST (deterministic) ◄── GATE: output-guard → worktree verify → heal branch
```

| Control | Where | Mitigates (OWASP LLM Top 10) |
|---|---|---|
| Repo text only travels in a JSON data field + "untrusted data" boundary; instruction-like text is flagged and reported as CWE-1427 | `router.py`, `guard.py` | Prompt injection |
| Output re-validated against schema even when decoding is "constrained"; model cannot cite files/lines it wasn't shown or invent ids | `validate.py`, `router.py` | Improper output handling |
| Model never executes anything; patches pass an output guard (single file, no protected paths, no network/eval/TLS-bypass added, size cap) then an ephemeral-worktree gate | `guard.py`, `healing_gate.py` | Excessive agency |
| Loopback-only endpoint by default, key from env var, redirects refused, bounded responses | `backends.py` | Sensitive-info disclosure / egress |
| Verify env scrubbed, rlimited, hooks disabled; promotion on `heal/daily-YYYYMMDD` without touching your tree; High/Critical need human sign-off | `healing_gate.py` | Excessive agency, supply chain |
| Tamper-tolerant cache (bad cache = miss), model/prompt/profile in cache key | `telemetry.py`, `cli.py` | Poisoning |

(OWASP's LLM list was reorganised for 2026 — see `docs/THREAT_MODEL.md` for the mapping and sources.)

## Grammar-constrained or grammar-less

`--grammar-mode json_schema` (default) sends a strict `response_format` so the engine's grammar sampler enforces the
schema. `--grammar-mode none` is **grammar-less**: the schema goes in the prompt, the harness extracts and validates
the JSON, and retries *statelessly* (only the validator message is fed back, never the model's previous output). Both
paths end in the same validator, so a weaker engine costs retries, not safety.

## Quick start

```bash
pip install -e ".[dev]" && pytest -q

# No model: deterministic rules (works offline, in CI)
stackalign scan /path/to/repo --profile stackalign --scope all
stackalign scan /path/to/repo --profile 5-senses   --scope all

# With a local model (llama.cpp server shown)
stackalign scan /path/to/repo --profile stackalign --backend openai \
    --base-url http://127.0.0.1:8080/v1 --model local --grammar-mode none

# Let the model propose patches; only gate-verified ones are committed to heal/daily-YYYYMMDD
stackalign scan /path/to/repo --profile 5-senses --backend openai --heal
```

Scopes: `24h` (default; commits in the last 24h + uncommitted), `staged`, `all`.
Outputs in `<repo>/.stackalign/`: `daily_report.sarif`, `baseline.json`, `cache.json`.
Suppress a reviewed line with `# sa-ignore: RULE-ID`.

Exit codes: `0` clean · `1` confirmed Critical/High · `2` harness/schema/backend fault (baseline untouched).

## Profiles (`src/stackalign/profiles/*.json`)

`stackalign`, `5-senses`, `default`. A profile sets excluded paths (tests/fixtures are out of scope on purpose),
`verify_cmds`, **`protected_paths` the healer may never patch** (CI, signature verification, TLS, firewall, ...), disabled
rules and a short project context given to the model. Copy one to customise for another project.

## Honest limits

* Rules are line-oriented heuristics: they produce *candidates*; reviewed output of the first full run is in `docs/AUDIT-2026-12-09.md`.
* The gate is process hygiene, not a sandbox: `make test` runs repo code. Scan untrusted repos inside a container/VM, or
  set a `verify_wrapper` (bwrap/nsjail).
* The model path was tested with scripted fake backends and a mock HTTP server, not a real model. Expect to tune prompts
  and `--grammar-mode` for yours.
* Cached findings are not re-healed; delete `cache.json` to force it.

## Layout

`src/stackalign/` — `slicer.py` `rules.py` `guard.py` `validate.py` `router.py` `backends.py` `healing_gate.py`
`telemetry.py` `cli.py` `profiles/` · `prompts/` · `tests/` (23) · `docs/` · `proposed-patches/`

MIT License.
