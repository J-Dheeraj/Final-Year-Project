"""
pipeline_models.py — Pydantic data models for cve_pipeline.py.

Extracted from cve_pipeline.py (F03 maintainability: 3310-line file).
Importers continue to access these via ``import cve_pipeline as pipeline``
(cve_pipeline.py re-exports them all); this module is the canonical source.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class AdvisoryResult(BaseModel):
    ghsa_id:           str | None = None
    cve_id:            str | None = None
    package_name:      str | None = None
    ecosystem:         str | None = None
    severity:          str | None = None
    cvss_score:        float | None = None
    affected_versions: list[str]  = Field(default_factory=list)
    patched_versions:  list[str]  = Field(default_factory=list)
    file_locations:    list[dict] = Field(default_factory=list)
    root_cause:        str | None = None
    references:        list[str]  = Field(default_factory=list)
    raw_description:   str | None = None


class VulnAnalysisResult(BaseModel):
    vulnerability_class: str = "UNKNOWN"
    cwe:                 str = "N/A"
    confidence:          str = "LOW"
    unsafe_patterns:     list[dict] = Field(default_factory=list)
    changed_functions:   list[str]  = Field(default_factory=list)
    fix_summary:         str = ""
    trigger_conditions:  str = ""
    diff_summary:        dict = Field(default_factory=dict)


class SSRFProbeResult(BaseModel):
    ran:                bool        = False
    skip_reason:        str | None  = None
    probe_type:         str         = ""
    vulnerable_verdict: str | None  = None
    patched_verdict:    str | None  = None
    vulnerable_detail:  str | None  = None
    patched_detail:     str | None  = None
    ssrf_confirmed:     bool        = False
    callback_port:      int | None  = None
    elapsed_s:          float | None = None
    poc_payload:        str         = ""
    curl_commands:      list[str]   = Field(default_factory=list)
    bypass_results:     list[dict]  = Field(default_factory=list)


class ExploitArtifacts(BaseModel):
    """Stage 3.5 — generated exploit PoC + minimal vulnerable target app."""
    generated:       bool = False
    skip_reason:     str  = ""
    poc_path:        str  = ""   # absolute path to poc.py
    target_app_path: str  = ""   # absolute path to target_app.py
    vuln_class:      str  = ""
    poc_summary:     str  = ""   # one-line description of what the PoC does
    iterations:      int  = 1    # generation attempt number (v0, v1, …)
    # Gate 1 of the live-LLM plan: record how poc.py/target_app.py were actually
    # produced, so a template fallback that silently masked a failed live attempt
    # becomes a measured outcome instead of an invisible footnote. One of:
    # "llm_live_success" (both files from a live model), "llm_live_failed" (a
    # model was available but did not produce both — templates filled in),
    # "template" (no model available), or "" when generation did not run.
    generation_outcome: str = ""
    # Provenance of the live-model attempt, required by the benchmark protocol
    # ("record ... model ID ... in every report"): which backend answered and
    # the exact model tag. Empty when no live model was used.
    generation_backend: str = ""   # "claude" | "ollama" | "none"
    generation_model:   str = ""   # e.g. "qwen2.5-coder:7b" or "claude-cli"
    # Real, measured cost of the generation call: run time, input/output
    # tokens, and $ cost, per CVE, as requested — not an estimate.  Ollama
    # supplies real token counts + duration from its own API response;
    # Claude CLI text output exposes neither, so those fields stay None
    # (unknown) rather than a fabricated number. cost_usd is 0.0 for local
    # Ollama (real — no billing), None when unknown (Claude CLI) or unset.
    generation_duration_s:    float | None = None
    generation_input_tokens:  int   | None = None
    generation_output_tokens: int   | None = None
    generation_cost_usd:      float | None = None
    # Same, for Stage 3.8's patch-generation call (a second, separate
    # live-model call; not the same measurement as generation_* above).
    patch_gen_duration_s:     float | None = None
    patch_gen_input_tokens:   int   | None = None
    patch_gen_output_tokens:  int   | None = None
    patch_gen_cost_usd:       float | None = None
    # Alternate attack payloads for the same vulnerability class (distinct
    # from the one baked into exploit()'s default), so Stage 3.8 can test a
    # patch against more than the single payload the original PoC happens
    # to use. A patch that only blocklists that one literal payload would
    # otherwise pass validation while remaining trivially bypassable by any
    # other payload for the same flaw - this is the check that catches that.
    payload_variants: list[str] = Field(default_factory=list)
    # Stage 3.6 — did the generated artifact actually get RUN, and did it
    # actually reproduce the bug? Before this, an artifact could sit on disk
    # forever with nobody (human or pipeline) ever confirming it worked -
    # "generated" and "confirmed" were being treated as the same thing when
    # they are not.
    executed:              bool        = False
    execution_skip_reason: str         = ""
    exit_code:              int | None = None
    dynamically_confirmed:  bool | None = None   # True only if the PoC actually exploited it
    execution_log:          str        = ""
    # Stage 3.7 - self-improvement: each failed-then-revised attempt, in
    # order, so the report shows not just the final outcome but *how* it
    # got there (or didn't).
    refinement_history: list[dict] = Field(default_factory=list)
    # Stage 3.8 - patch generation & validation. `patch_validated` is only
    # ever True after the original exploit is re-run against the patched
    # target and confirmed to now FAIL while /health still passes - never
    # set from the LLM's own claim about its patch.
    patch_attempted:      bool       = False
    patch_skip_reason:    str        = ""
    patched_target_path:  str        = ""
    patch_summary:        str        = ""   # one-line description of the fix
    patch_validated:      bool | None = None
    patch_validation_log: str        = ""
    # Corrected validator (2026-09-25): `patch_validated` above cannot tell
    # a deliberate rejection apart from an unrelated crash in the patched
    # route (the round-5 CVE-2026-78683 false acceptance - a missing `io`
    # import crashed the handler for every request, which still satisfied
    # the old exploit-fails+health-passes check). These three fields are
    # purely additive: `patch_validated` keeps its original meaning and old
    # reports are unaffected. `patch_verdict` is the report-facing summary.
    patch_exploit_blocked:    bool | None = None  # exploit failed WITHOUT crashing the route
    patch_function_preserved: bool | None = None  # a benign request to the same route still works
    patch_benign_probe_log:   str         = ""
    # Additive, stricter signal alongside patch_function_preserved above
    # (2026-10-13): crash-absence alone cannot tell a working route apart
    # from one that was deleted and now cleanly returns 404/401/403/etc -
    # an independent review found this exact gap. Parsed from the benign
    # probe's own werkzeug access-log line, not from the reused PoC
    # script's class-specific success marker (which a generic benign
    # payload never triggers by design). Purely additive: does not change
    # patch_function_preserved, patch_validated, or patch_verdict, so
    # every already-reported result under those fields' original meaning
    # is unaffected.
    patch_benign_probe_status_code:  int  | None = None
    patch_function_preserved_strict: bool | None = None
    # One of: "heuristic_fix_screened", "regression_broke_route",
    # "inconclusive_crash", "not_blocked", or "" if patch generation/
    # validation never ran. Was "confirmed_fix" until 2026-10-13: renamed
    # because this verdict is the crash-absence heuristic above, not a
    # vulnerability-class-specific expected-response check - "confirmed"
    # overstated what was actually established. This renames the LABEL
    # only, not the underlying check, so it does not change what any
    # already-reported run's patch_validation_log or patch_* booleans
    # mean; historical reports already on disk still legitimately say
    # "confirmed_fix" under the meaning that string had when they were
    # written. "confirmed_fix" remains reserved for separately content-
    # verified cases (the real-upstream and reassessment paths), which
    # use their own independent verdict fields, not this one.
    patch_verdict: str = ""


class PipelineReport(BaseModel):
    """Final structured report — this is what the agent must produce."""

    pipeline_id:       str
    cve_id:            str
    generated_at:      str
    stages_completed:  list[str]  = Field(default_factory=list)
    stages_failed:     list[str]  = Field(default_factory=list)

    advisory:          AdvisoryResult     | None = None
    analysis:          VulnAnalysisResult | None = None
    ssrf_probe:        SSRFProbeResult    | None = None
    exploit_artifacts: ExploitArtifacts   | None = None

    overall_risk:      str = "UNKNOWN"   # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    summary:           str = ""
    recommendations:   list[str] = Field(default_factory=list)
    errors:            list[str] = Field(default_factory=list)
    # Wall-clock seconds for the whole run (PipelineDeps.t_start was always
    # tracked via elapsed() but never surfaced on the report until now -
    # src/metrics.py reads this for its per-CVE timing numbers).
    elapsed_s:         float = 0.0
    # Real, measured totals across every live-model call this run made
    # (currently Stage 3.5 generation + Stage 3.8 patch generation - the sum
    # of ExploitArtifacts' generation_*/patch_gen_* fields), kept as a stored
    # field rather than something every report reader must re-derive.
    # duration/token totals are None only when NO live-model call happened
    # at all (pure template run); a 0.0 cost is real (local Ollama), not
    # "unknown".
    total_llm_duration_s:     float | None = None
    total_llm_input_tokens:   int   | None = None
    total_llm_output_tokens:  int   | None = None
    total_llm_cost_usd:       float | None = None
