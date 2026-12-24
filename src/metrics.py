"""Experiment/metrics harness — scores reports/CVE-*/report.json the way
AIxCC/OSS-CRS report results: bugs confirmed, PoV rate, patch-validation
rate, wall-clock time, and an LLM-call count as a crude budget proxy.

Real, not aspirational: every number here is read directly off a
report.json already on disk, produced by a real pipeline run - nothing
here re-runs the pipeline or estimates anything the pipeline itself
didn't already record. Run as `python -m src.metrics` from the repo
root; writes reports/METRICS.md and prints a summary to stdout.
"""
from __future__ import annotations

from evidence_io import read_json
from study_rosters import require_pairs
import math
import statistics
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = REPO_ROOT / "reports"


def _load_reports() -> list[dict]:
    reports = []
    for path in sorted(REPORTS_DIR.glob("CVE-*/report.json")):
        data = read_json(path.read_bytes(), path)
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected an object")
        if data.get("cve_id", path.parent.name) != path.parent.name:
            raise ValueError(f"{path}: conflicting case ID")
        art = data.get("exploit_artifacts")
        if art is not None and not isinstance(art, dict):
            raise ValueError(f"{path}: invalid artifact record")
        for key in ("dynamically_confirmed", "executed", "patch_attempted", "patch_validated"):
            value = (art or {}).get(key)
            if value is not None and type(value) is not bool:
                raise ValueError(f"{path}: invalid {key}")
        if (art or {}).get("patch_validated") is True and art.get("patch_attempted") is not True:
            raise ValueError(f"{path}: validation without an attempt")
        if (art or {}).get("dynamically_confirmed") is True and art.get("executed") is False:
            raise ValueError(f"{path}: confirmation contradicts execution flag")
        for key in ("elapsed_s", "total_llm_duration_s", "total_llm_cost_usd",
                    "total_llm_input_tokens", "total_llm_output_tokens"):
            value = data.get(key)
            if value is None:
                continue
            if (type(value) not in (int, float) or value < 0
                    or (type(value) is float and not math.isfinite(value))
                    or (key.endswith("_tokens") and type(value) is not int)):
                raise ValueError(f"{path}: invalid {key}")
        reports.append(data)
    return reports


def _llm_call_estimate(report: dict) -> int:
    """Crude proxy for LLM-call budget: count refinement attempts whose
    source is 'llm' (Stage 3.7), plus 1 if a patch was attempted (Stage
    3.8 makes exactly one call per attempt). Stage 2's own classification
    call and Stage 3.5's generation call aren't separately logged on the
    report today, so this under-counts real usage - stated here rather
    than silently presented as exact."""
    art = report.get("exploit_artifacts") or {}
    calls = sum(1 for e in art.get("refinement_history", []) if e.get("source") == "llm")
    if art.get("patch_attempted"):
        calls += 1
    return calls


def compute_metrics() -> dict:
    reports = _load_reports()
    n = len(reports)
    if n == 0:
        return {"n_cves": 0}

    observed = sum((r.get("exploit_artifacts") or {}).get("dynamically_confirmed") is not None for r in reports)
    confirmed = [r for r in reports if (r.get("exploit_artifacts") or {}).get("dynamically_confirmed")]
    executed  = [r for r in reports if (r.get("exploit_artifacts") or {}).get("executed")]
    patch_attempted = [r for r in reports if (r.get("exploit_artifacts") or {}).get("patch_attempted")]
    patch_validated = [r for r in patch_attempted if (r.get("exploit_artifacts") or {}).get("patch_validated")]
    refined = [r for r in reports if (r.get("exploit_artifacts") or {}).get("refinement_history")]

    by_class: dict[str, dict] = {}
    for r in reports:
        cls = (r.get("analysis") or {}).get("vulnerability_class", "UNKNOWN")
        slot = by_class.setdefault(cls, {"attempted": 0, "confirmed": 0})
        slot["attempted"] += 1
        if (r.get("exploit_artifacts") or {}).get("dynamically_confirmed"):
            slot["confirmed"] += 1

    elapsed = [r.get("elapsed_s", 0.0) for r in reports if r.get("elapsed_s") is not None]
    llm_calls = [_llm_call_estimate(r) for r in reports]

    # Real (not estimated) totals from the live-LLM Gate-1/2 instrumentation
    # (total_llm_* on PipelineReport). None-safe and reported separately from
    # the llm_calls_*_estimate above rather than merged with it: older
    # reports predate this field and simply don't contribute, which is
    # honest under-reporting, not backfilled or guessed.
    llm_duration = [r["total_llm_duration_s"] for r in reports if r.get("total_llm_duration_s") is not None]
    llm_in_tok   = [r["total_llm_input_tokens"] for r in reports if r.get("total_llm_input_tokens") is not None]
    llm_out_tok  = [r["total_llm_output_tokens"] for r in reports if r.get("total_llm_output_tokens") is not None]
    llm_cost     = [r["total_llm_cost_usd"] for r in reports if r.get("total_llm_cost_usd") is not None]
    n_with_real_llm_metrics = len(llm_duration)

    return {
        "n_cves": n,
        "n_observed": observed,
        "n_confirmed": len(confirmed),
        "pov_confirmation_rate": round(len(confirmed) / n, 3),
        "n_executed": len(executed),
        "n_self_improved": len(refined),
        "n_attempt_flags": sum((r.get("exploit_artifacts") or {}).get("patch_attempted") is not None
                               for r in reports),
        "n_validation_flags": sum(r["exploit_artifacts"].get("patch_validated") is not None
                                  for r in patch_attempted),
        "n_patch_attempted": len(patch_attempted),
        "n_patch_validated": len(patch_validated),
        "patch_validation_rate": (
            round(len(patch_validated) / len(patch_attempted), 3)
            if patch_attempted and all(r["exploit_artifacts"].get("patch_validated") is not None
                                       for r in patch_attempted) else None
        ),
        "by_vuln_class": by_class,
        "elapsed_s_mean": round(statistics.mean(elapsed), 2) if elapsed else None,
        "elapsed_s_median": round(statistics.median(elapsed), 2) if elapsed else None,
        "llm_calls_total_estimate": sum(llm_calls),
        "llm_calls_mean_estimate": round(statistics.mean(llm_calls), 2) if llm_calls else 0,
        "field_counts": [len(v) for v in (llm_duration, llm_in_tok, llm_out_tok, llm_cost)],
        "n_with_real_llm_metrics": n_with_real_llm_metrics,
        "llm_duration_s_total": round(sum(llm_duration), 2) if llm_duration else None,
        "llm_input_tokens_total": sum(llm_in_tok) if llm_in_tok else None,
        "llm_output_tokens_total": sum(llm_out_tok) if llm_out_tok else None,
        "llm_cost_usd_total": round(sum(llm_cost), 4) if llm_cost else None,
    }


def render_markdown(m: dict) -> str:
    if m.get("n_cves", 0) == 0:
        return "# Metrics\n\nNo reports found under reports/CVE-*/report.json.\n"

    fields = []
    for key, label, count in zip(
        ("llm_duration_s_total", "llm_input_tokens_total", "llm_output_tokens_total", "llm_cost_usd_total"),
        ("duration (s)", "input tokens", "output tokens", "estimated cost (USD)"),
        m["field_counts"], strict=True,
    ):
        value = m[key] if count else "unavailable"
        fields.append(f"{label}: {value} ({count}/{m['n_cves']} records)")
    lines = [
        "# Pipeline metrics",
        "",
        "Computed by `python -m src.metrics` directly from `reports/CVE-*/report.json` "
        "already on disk — no re-run, no estimation beyond what's noted.",
        "",
        f"- CVEs in catalog: **{m['n_cves']}**",
        f"- Confirmed across catalogue: **{m['n_confirmed']}/{m['n_cves']} "
        f"({m['pov_confirmation_rate']:.0%})**",
        f"- Binary confirmation flags: {m['n_observed']}/{m['n_cves']}. "
        f"Indeterminate: {m['n_cves'] - m['n_observed']}",
        f"- Self-improvement (Stage 3.7) invoked: **{m['n_self_improved']}**",
        f"- Recorded patch attempts: {m['n_patch_attempted']}. "
        f"Attempt flags available: {m['n_attempt_flags']}/{m['n_cves']}",
        f"- Positive historical validation flags: {m['n_patch_validated']}. "
        f"Validation flags available for {m['n_validation_flags']} recorded attempts. "
        + (f"Pass rate: {m['patch_validation_rate']:.0%}" if m['patch_validation_rate'] is not None
           else "Pass rate unavailable."),
        (f"- Wall-clock per CVE: mean **{m['elapsed_s_mean']}s**, "
         f"median **{m['elapsed_s_median']}s**"
         if m['elapsed_s_mean'] is not None else
         "- Wall-clock per CVE: not available (older reports predate `elapsed_s`)"),
        f"- LLM calls per CVE (estimate, undercounts Stage 2/3.5): "
        f"mean **{m['llm_calls_mean_estimate']}**, total **{m['llm_calls_total_estimate']}**",
        "- Archived top-level model fields (revision calls may be omitted) — " + ", ".join(fields),
        "",
        "## By vulnerability class",
        "",
        "| Class | Confirmed | Attempted | Rate |",
        "|---|---|---|---|",
    ]
    for cls, slot in sorted(m["by_vuln_class"].items()):
        rate = slot["confirmed"] / slot["attempted"] if slot["attempted"] else 0
        lines.append(f"| {cls} | {slot['confirmed']} | {slot['attempted']} | {rate:.0%} |")
    lines.append("")
    return "\n".join(lines)


def job_coverage(path: Path) -> str:
    rows = read_json(path.read_bytes(), path)
    if not isinstance(rows, list) or not rows:
        raise ValueError("missing job rows")
    pairs = set()
    for row in rows:
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row[k].strip()
                                                for k in ("model", "cve", "status")):
            raise ValueError("invalid job record")
        pair = row["model"], row["cve"]
        if pair in pairs:
            raise ValueError("duplicate model and case")
        pairs.add(pair)
    require_pairs("Claude", pairs)
    models = {m for m, _ in pairs}
    cases = {c for _, c in pairs}
    ok = sum(r["status"] == "ok" for r in rows)
    return (f"## December job coverage\n\nSource: [{path.name}]({path.name})\n\n"
            f"{len(models)} models and {len(cases)} cases. {len(pairs)} distinct pairs. "
            f"{ok} jobs marked OK. Job status alone establishes neither confirmation "
            "nor patch acceptance. This cohort is separate from the catalogue above.\n")


def main() -> None:
    md = render_markdown(compute_metrics())
    jobs = REPORTS_DIR / "delta_harness2_2026-12-14_summary.json"
    if jobs.exists():
        md += "\n" + job_coverage(jobs)
    out = REPORTS_DIR / "METRICS.md"
    out.write_text(md, encoding="utf-8")
    print(md)
    print(f"Written to {out}")


if __name__ == "__main__":
    main()
