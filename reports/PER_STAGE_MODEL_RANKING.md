# Per-Stage Model Ranking

Generated: 2026-12-14 from 84 existing reports (14 models x 6 CVEs)

## Stage 3.5: Exploit Confirmation (dynamically_confirmed)

| Rank | Model | Confirmed/6 | Type |
|------|-------|------------|------|
| 1 | claude-haiku-4-5 | 6/6 | Cloud |
| 1 | claude-opus-4-7 | 6/6 | Cloud |
| 1 | claude-opus-4-8 | 6/6 | Cloud |
| 1 | claude-opus-4-6 | 6/6 | Cloud |
| 1 | claude-sonnet-4-6 | 6/6 | Cloud |
| 1 | claude-sonnet-5 | 6/6 | Cloud |
| 7 | qwen2.5-coder_7b | 5/6 | Local |
| 8 | deepseek-coder-v2_16b | 4/6 | Local |
| 9 | qwen2.5-coder_1.5b | 3/6 | Local |
| 10 | codellama_13b | 2/6 | Local |
| 10 | llama3.1_8b | 2/6 | Local |
| 12 | qwen2.5-coder_3b | 1/6 | Local |
| 13 | gemma2_9b | 0/6 | Local |
| 13 | mistral_7b | 0/6 | Local |

**Best overall**: all 6 Claude models (perfect)
**Best local**: qwen2.5-coder:7b (5/6, free to run)

## Stage 3.8: Patch Validation (patch_verdict == confirmed_fix)

| Rank | Model | Fixed/6 | Refines | Cost tier |
|------|-------|---------|---------|-----------|
| 1 | claude-haiku-4-5 | 5/6 | 2 | Cheapest Claude |
| 1 | claude-opus-4-7 | 5/6 | 0 | Most expensive |
| 1 | claude-opus-4-8 | 5/6 | 0 | Most expensive |
| 4 | claude-opus-4-6 | 4/6 | 0 | Expensive |
| 4 | claude-sonnet-4-6 | 4/6 | 1 | Mid |
| 4 | claude-sonnet-5 | 4/6 | 0 | Mid |

**September evidence audit.** Across 48 local records, 17 confirmation flags are true, 22 false and 9 null. That gives 17/39 among recorded binary outcomes and 17/48 across planned pairs. Of the 48 records, 17 have `patch_attempted=true` and all 17 record `patch_validated=false`. The other 31 have no attempt. No local record contains a patch verdict. Thus 0/17 attempts passed this check. The data do not establish that all 48 attempts failed.

The hosted cohort contains 27 historical `confirmed_fix` labels, eight `not_blocked` labels and one `inconclusive_crash`. These are recorded labels under the September protocol. They do not establish independent validation or equivalence to later screening criteria.

## September source inventory

- reports/multi_model_comparison_2026-09-23 (48 local records)
- reports/model_comparison_pilot_2026-09-25 (36 hosted records)

The audit checked 84 model–case paths at [f546793](https://github.com/J-Dheeraj/Final-Year-Project/tree/f546793/reports). Each report's CVE identifier matched its filename. The separate catalogue run is excluded from this count.

## Errata

**CVE-2026-54729 (SSRF) PoC fixed 2026-12-14**

The standalone PoC hardcoded `169.254.169.254` (AWS EC2 IMDS — not reachable locally).
The app was making the outbound request but had nowhere to land, so exit code was 1.
Fixed by replacing the IMDS target with a one-shot local TCP callback listener.
Post-fix: standalone report updated to `dynamically_confirmed=True`, wazuh crossref
now shows 6/6 pipeline-only, 0 neither.

Model ranking scores above are unaffected: they come from multi-model comparison runs
which already had independent results for this CVE (13/29 confirmed across all models).

## Delta Run: Stage 3.7 Harness2 PPC (2026-12-14)

**Evidence review pending.** The December design has 36 planned model–CVE pairs. The archived README reports 35 confirmations and the ranking report claims 36. They disagree on Sonnet 5 (5/6 versus 6/6). The patch table identifies one missing Haiku record for CVE-2026-54729. The four reported Haiku screens correspond to 4/5 observed and 4/6 planned if that omission is correct. A screen alone cannot establish a confirmed fix.

The original [README](https://github.com/J-Dheeraj/Final-Year-Project/blob/2536ebe/README.md#L695-L721) and [ranking tables](https://github.com/J-Dheeraj/Final-Year-Project/blob/2536ebe/reports/PER_STAGE_MODEL_RANKING.md#L72-L119) preserve both accounts. Withhold the overall rate and model comparisons until a case-level inventory reconciles the missing record, verdicts and run identities. September results belong to separate cohorts.

The recorded 13 stage events and 23 refinement log lines do not establish 36 unique completed observations. Match each event to its run ID before counting it.
