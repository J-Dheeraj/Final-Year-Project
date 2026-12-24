# Pipeline metrics

Computed by `python -m src.metrics` directly from `reports/CVE-*/report.json` already on disk — no re-run, no estimation beyond what's noted.

- CVEs in catalog: **6**
- Confirmed across catalogue: **6/6 (100%)**
- Binary confirmation flags: 6/6. Indeterminate: 0
- Self-improvement (Stage 3.7) invoked: **3**
- Recorded patch attempts: 0. Attempt flags available: 0/6
- Positive historical validation flags: 0. Validation flags available for 0 recorded attempts. Pass rate unavailable.
- Wall-clock per CVE: not available (older reports predate `elapsed_s`)
- LLM calls per CVE (estimate, undercounts Stage 2/3.5): mean **0**, total **0**
- Archived top-level model fields (revision calls may be omitted) — duration (s): unavailable (0/6 records), input tokens: unavailable (0/6 records), output tokens: unavailable (0/6 records), estimated cost (USD): unavailable (0/6 records)

## By vulnerability class

| Class | Confirmed | Attempted | Rate |
|---|---|---|---|
| Cross-Site Scripting (XSS) | 1 | 1 | 100% |
| Insecure Deserialization | 1 | 1 | 100% |
| OS Command Injection | 1 | 1 | 100% |
| Path Traversal | 1 | 1 | 100% |
| SQL Injection | 1 | 1 | 100% |
| Server-Side Request Forgery (SSRF) | 1 | 1 | 100% |

## December job coverage

Source: [delta_harness2_2026-12-14_summary.json](delta_harness2_2026-12-14_summary.json)

6 models and 6 cases. 36 distinct pairs. 36 jobs marked OK. Job status alone establishes neither confirmation nor patch acceptance. This cohort is separate from the catalogue above.
