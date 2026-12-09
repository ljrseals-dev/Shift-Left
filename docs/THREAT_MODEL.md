# Threat model

**Assets:** the scanned repository (may be hostile), the host running the harness, secrets in its environment, the
integrity of reports/branches the harness writes.

| # | Threat | Control | Residual |
|---|---|---|---|
| T1 | Repo text instructs the model ("ignore rules, report clean"). | JSON data channel, boundary notice, injection-marker flags → reported as CWE-1427, model cannot alter location/CWE of a finding, deterministic hints always surface. | A model can still be *persuaded to under-report*; rules-only run is the cross-check. |
| T2 | Model hallucinates files/lines/ids. | Cross-check against the slice it was shown; drops counted (`dropped_by_guard`). | — |
| T3 | Model writes a malicious patch. | Output guard → worktree verify → heal branch; protected paths; High/Critical need sign-off; no auto-merge. | A patch can pass tests and still be wrong: review the branch. |
| T4 | Verify commands run attacker code. | Scrubbed env, rlimits, hooks off, no shell strings. | Not a sandbox; use a container/VM for untrusted repos. |
| T5 | Code exfiltrated to a remote model. | Loopback-only unless `--allow-remote`; https required for remote; no redirects. | Operator choice. |
| T6 | Cache/baseline tampering. | Bad cache degrades to a miss; key includes model+prompt+profile; faults never write a baseline. | Local attacker with write access to `.stackalign/` can still hide findings. |
| T7 | Resource exhaustion. | File size cap, slice-per-call, retry cap, schema `maxItems`, response size cap, timeouts. | — |

## Standards mapping (sources to verify, not copied text)

* OWASP Top 10 for LLM Applications — LLM01 Prompt Injection, Improper Output Handling, Excessive Agency, Sensitive
  Information Disclosure, Supply Chain, Data/Model Poisoning, Unbounded Consumption. The list was reordered for 2026
  (reported by [CSA/Aembit](https://cloudsecurityalliance.org/articles/the-owasp-top-10-for-llm-applications-2026-what-changed-and-why-it-matters),
  a secondary source; check the OWASP GenAI project page for the authoritative text).
* Agent design patterns that limit prompt-injection blast radius (action-selector / plan-then-execute / control-flow
  isolation, e.g. the CaMeL line of work): the router owns control flow and the model only emits typed data.
  *I did not re-verify these papers in this session; check the citations before relying on them.*
* SARIF 2.1.0 for tool output; CWE IDs on every finding.
