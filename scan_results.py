"""
Run from the FYP repo root in WSL2:
    python scan_results.py

Reads every <run_dir>/<model>/<CVE-ID>.json under reports/ and prints
per-model confirmed/6 and confirmed_fix/6 rankings.
"""
import json, pathlib

REPORT_ROOTS = [
    "reports/multi_model_comparison_2026-09-23",
    "reports/model_comparison_pilot_2026-09-25",
    "reports/llm_catalog_run_2026-09-24_round5",
    "reports/delta_harness2_2026-12-14",
]
CVE_IDS = {
    "CVE-2026-23949", "CVE-2026-27602", "CVE-2026-42208",
    "CVE-2026-46492", "CVE-2026-54729", "CVE-2026-78683",
}

# model -> cve -> {confirmed, patch_verdict, backend}
results = {}

for root in REPORT_ROOTS:
    root_path = pathlib.Path(root)
    if not root_path.exists():
        print(f"[skip] {root} not found")
        continue
    for model_dir in sorted(root_path.iterdir()):
        if not model_dir.is_dir():
            continue
        model = model_dir.name
        for jf in model_dir.glob("*.json"):
            cve = jf.stem
            if cve not in CVE_IDS:
                continue
            try:
                d = json.loads(jf.read_text(encoding="utf-8"))
            except Exception as e:
                print(f"[error] {jf}: {e}")
                continue
            ea = d.get("exploit_artifacts", d)  # metrics nested here in current schema
            results.setdefault(model, {})[cve] = {
                "confirmed":    ea.get("dynamically_confirmed"),
                "patch":        ea.get("patch_verdict", ""),
                "backend":      ea.get("generation_backend", "?"),
                "refine_count": len(ea.get("refinement_history", [])),
            }

print(f"\n{'Model':<35} {'Stage3.5 confirmed':>18} {'Stage3.8 fix':>13} {'Refines':>8}")
print("-" * 78)

rows = []
for model, cves in results.items():
    confirmed  = sum(1 for v in cves.values() if v["confirmed"])
    fixed      = sum(1 for v in cves.values() if v["patch"] == "confirmed_fix")
    refines    = sum(v["refine_count"] for v in cves.values())
    n          = len(cves)
    rows.append((model, confirmed, fixed, refines, n))

for model, confirmed, fixed, refines, n in sorted(rows, key=lambda r: (-r[1], -r[2])):
    print(f"{model:<35} {confirmed:>5}/{n:<11} {fixed:>5}/{n:<6} {refines:>8}")

print(f"\nTotal models seen: {len(rows)}")
missing = [m for m, _, _, _, n in rows if n < 6]
if missing:
    print(f"\nModels with < 6 CVEs covered (gaps to fill if needed):")
    for m, confirmed, fixed, _, n in [(r[0],r[1],r[2],r[3],r[4]) for r in rows if r[4] < 6]:
        print(f"  {m}: {n}/6 CVEs")
