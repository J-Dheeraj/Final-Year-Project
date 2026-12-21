# December 2026 three-provider evidence summary

| Provider | Models | CVEs | Pairs | Exploited | Not Exploited | Incompatible | No Target | Binary | Positive rate |
|---|---|---|---|---|---|---|---|---|---|
| Claude | 6 | 6 | 36 | 12 | 1 | 19 | 4 | 13 | 12/13 |
| Ollama | 6 | 6 | 36 | 3 | 3 | 24 | 6 | 6 | 3/6 |
| GPT | 25 | 6 | 150 | 17 | 10 | 92 | 31 | 27 | 17/27 |
| Total | 37 | 6 | 222 | 32 | 14 | 135 | 41 | 46 | 32/46 |

Pairs = models x CVEs per provider. Binary counts EXPLOITED and NOT_EXPLOITED only.
Positive rate = EXPLOITED / binary pairs. Incompatible and No Target are not included
in the binary denominator. The three Ollama EXPLOITED records were initially
archived without nested execution results; run_result has been backfilled from
per-model run directories. The two CVE-2026-78683 entries share identical PoC
scripts (843 bytes), suggesting possible artifact reuse by the harness.
