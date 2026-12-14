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
| 7 | (all 8 local models) | 0/6 | — | Free |

**Best cost-to-fix ratio**: claude-haiku-4-5 (5/6 at lowest Claude price)
**Local models**: 0/48 patch validations — cannot patch reliably at all

## Key Finding for Showcase

Local models are viable for Stage 3.5 exploit confirmation (qwen2.5-coder:7b: 5/6)
but completely fail at Stage 3.8 patch generation (0/48 across all 8 models).

Recommended pipeline split:
- Stage 3.5: qwen2.5-coder:7b (free, 5/6 confirmation rate)
- Stage 3.8: claude-haiku-4-5 (cheapest cloud, best confirmed_fix rate)

## Data sources

- reports/multi_model_comparison_2026-09-23 (8 Ollama models)
- reports/model_comparison_pilot_2026-09-25 (6 Claude models)
- reports/llm_catalog_run_2026-09-24_round5 (combined)

Total: 84 JSON reports, 6 CVEs each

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

**Run**: delta_harness2_2026-12-14 — 6 Claude models x 6 CVEs = 36 pairs  
**New data**: Stage 3.7 Harness2 Propose-Probe-Compose (PPC) refinement cycle  
**Cache**: Stages 1-3 shared across models (advisory/analysis/vuln_probe)

### Stage 3.5+3.7 Confirmed (with Harness2 PPC refinement)

| Model | Confirmed/6 | Refines | Notes |
|-------|-------------|---------|-------|
| claude-haiku-4-5 | 6/6 | 2 | 2 refines on CVE-2026-78683 only |
| claude-sonnet-4-6 | 6/6 | 2 | 1 refine each on 54729, 78683 |
| claude-sonnet-5 | 6/6 | 5 | 1 refine on 5 of 6 CVEs |
| claude-opus-4-6 | 6/6 | 5 | 1 refine on 5 of 6 CVEs |
| claude-opus-4-7 | 6/6 | 5 | 1 refine on 5 of 6 CVEs |
| claude-opus-4-8 | 6/6 | 5 | 1 refine on 5 of 6 CVEs |

**All 6 Claude models: 6/6 confirmed (100%)** — Stage 3.7 PPC refinement allows
haiku and sonnet to reach parity with opus on Stage 3.5 confirmation rate.

### Stage 3.8 Patch Verdicts (delta run)

| Model | Runs | heuristic_fix_screened | not_blocked | no_patch |
|-------|------|------------------------|-------------|----------|
| claude-haiku-4-5 | 5* | 4/5 | 1/5 | 0 |
| claude-sonnet-4-6 | 6 | 3/6 | 0 | 3/6 |
| claude-opus-4-6 | 6 | 0 | 0 | 6/6 |
| claude-opus-4-7 | 6 | 0 | 0 | 6/6 |
| claude-opus-4-8 | 6 | 0 | 0 | 6/6 |
| claude-sonnet-5 | 6 | 0 | 0 | 6/6 |

*haiku: CVE-2026-54729 (SSRF) run absent from delta set; 5 runs completed.

Note: `heuristic_fix_screened` = patch generated and blocks exploit via heuristic check,
but Stage 3.8 re-execution did not produce a full `confirmed_fix` verdict.
Opus and sonnet-5 models produced no patch in this run (patch step skipped by those models).

### Wazuh Cross-Reference (delta run)

- Pipeline JSON: 36/36 confirmed
- Pipeline log: 13 Stage-3.6 OK events, 23 Stage-3.7 refinement lines (MATCH)
- Wazuh indexer today: 549 total alerts, 0 pipeline-specific alerts
- Status: pipeline.log watcher active but custom rules need tuning to surface as alerts

### Data sources updated

- reports/delta_harness2_2026-12-14 (6 Claude models, Stage 3.7 Harness2 data)
- Total: 120 JSON reports across all runs
