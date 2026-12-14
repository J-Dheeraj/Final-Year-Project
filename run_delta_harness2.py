#!/usr/bin/env python3
"""
Delta run: 6 Claude models x 6 CVEs with Stage 3.7 Harness2 PPC cycle.
Resume-safe: skips pairs whose output JSON already exists.
Run from ~/fyp in WSL2:
    python run_delta_harness2.py
"""
import os, subprocess, sys, json
from pathlib import Path
from datetime import datetime

MODELS = [
    "claude-haiku-4-5",
    "claude-sonnet-4-6",
    "claude-sonnet-5",
    "claude-opus-4-6",
    "claude-opus-4-7",
    "claude-opus-4-8",
]

CVES = [
    "CVE-2026-23949",
    "CVE-2026-27602",
    "CVE-2026-42208",
    "CVE-2026-46492",
    "CVE-2026-54729",
    "CVE-2026-78683",
]

RUN_ID   = "delta_harness2_2026-12-14"
CACHE    = ".pipeline_cache_delta"
FYP      = Path(__file__).resolve().parent
RESULTS  = []

def run_one(model: str, cve: str) -> dict:
    out_dir  = FYP / "reports" / RUN_ID / model
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{cve}.json"
    if out_file.exists():
        print(f"[skip] {model:<24} {cve}  (already done)")
        return {"model": model, "cve": cve, "status": "skipped"}
    t0 = datetime.now()
    print(f"\n[run]  {model:<24} {cve}  {t0.strftime('%H:%M:%S')}")
    env = os.environ.copy()
    env["CLAUDE_MODEL"] = model
    cmd = [
        sys.executable, str(FYP / "cve_pipeline.py"),
        cve,
        "--format", "json",
        "--out", str(out_file),
        "--run-id", f"{RUN_ID}_{model}",
        "--cache-dir", CACHE,
    ]
    r = subprocess.run(cmd, env=env, cwd=FYP)
    elapsed = (datetime.now() - t0).seconds
    ok = r.returncode == 0 and out_file.exists()
    # check Ollama fallback if report was written
    backend = "?"
    if out_file.exists():
        try:
            d = json.loads(out_file.read_text())
            backend = d.get("exploit_artifacts", {}).get("generation_backend", "?")
        except Exception:
            pass
    status = "ok" if ok else f"fail({r.returncode})"
    print(f"[{status}] {model:<24} {cve}  backend={backend}  {elapsed}s")
    return {"model": model, "cve": cve, "status": status, "backend": backend, "elapsed_s": elapsed}

def main():
    total = len(MODELS) * len(CVES)
    done  = 0
    for model in MODELS:
        for cve in CVES:
            done += 1
            print(f"\n--- [{done}/{total}] ---")
            result = run_one(model, cve)
            RESULTS.append(result)
    # summary
    print("\n\n=== SUMMARY ===")
    ok_count   = sum(1 for r in RESULTS if r["status"] == "ok")
    skip_count = sum(1 for r in RESULTS if r["status"] == "skipped")
    fail       = [r for r in RESULTS if r["status"].startswith("fail")]
    ollama_fb  = [r for r in RESULTS if r.get("backend") not in ("claude", "?", None) and r["status"] == "ok"]
    print(f"ok={ok_count}  skipped={skip_count}  failed={len(fail)}")
    if fail:
        print("FAILURES:", [(r["model"], r["cve"]) for r in fail])
    if ollama_fb:
        print("OLLAMA FALLBACK DETECTED:", [(r["model"], r["cve"]) for r in ollama_fb])
    # write summary JSON
    summary_path = FYP / "reports" / f"{RUN_ID}_summary.json"
    summary_path.write_text(json.dumps(RESULTS, indent=2))
    print(f"Summary written: {summary_path}")

if __name__ == "__main__":
    main()
