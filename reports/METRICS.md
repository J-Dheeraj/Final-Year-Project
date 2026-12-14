# Pipeline metrics

Computed from `reports/*/report.json` (baseline catalog run) and `reports/delta_harness2_2026-12-14/` (Claude cloud run, 2026-12-14). No re-run, no estimation beyond what is noted.

## Baseline catalog run (8 Ollama local models + template fallback)

- CVEs in catalog: **6**
- Dynamically confirmed (PoV rate): **5/6 (83%)**
- Self-improvement (Stage 3.7) invoked: **3**
- Patch attempted (Stage 3.8): **0**
- Patch validated: **0 (none attempted)**
- Wall-clock per CVE: not available (older reports predate `elapsed_s`)
- Real live-model cost: $0 (all Ollama local inference)

## Delta harness2 run (6 Claude cloud models, 2026-12-14)

- Models: claude-haiku-4-5, claude-sonnet-4-6, claude-sonnet-5, claude-opus-4-6, claude-opus-4-7, claude-opus-4-8
- Total runs: **35** (haiku missing SSRF run; all others 6/6)
- Dynamically confirmed: **35/35 (100%)** across all completed Stage 3.6 runs
- Patch attempted (Stage 3.8): **8/35** (haiku 5/5, sonnet-4-6 3/6; opus and sonnet-5 skipped patch step)
- `heuristic_fix_screened` verdicts: **7** (haiku 4, sonnet-4-6 3)
- `not_blocked` verdicts: **1** (haiku)
- `confirmed_fix` verdicts: **0** (heuristic screening is not the same as full re-execution confirmation)
- Best patch model: claude-haiku-4-5 (5/5 attempts; cheapest Claude tier)

## By vulnerability class

| Class | Confirmed | Attempted | Rate |
|---|---|---|---|
| Cross-Site Scripting (XSS) | 1 | 1 | 100% |
| Insecure Deserialization | 1 | 1 | 100% |
| OS Command Injection | 1 | 1 | 100% |
| Path Traversal | 1 | 1 | 100% |
| SQL Injection | 1 | 1 | 100% |
| Server-Side Request Forgery (SSRF) | 0 | 1 | 0% |
