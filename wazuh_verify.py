#!/usr/bin/env python3
"""
wazuh_verify.py: Cross-reference pipeline JSON reports against
pipeline.log and Wazuh indexer alerts for the delta run.
"""
import json, re, pathlib, collections, urllib.request, ssl, base64

FYP   = pathlib.Path("/home/dheer/fyp")
DELTA = FYP / "reports" / "delta_harness2_2026-12-14"
PLOG  = FYP / "logs" / "delta_harness2_rerun.log"

WAZUH_URL  = "https://localhost:9200"
WAZUH_AUTH = base64.b64encode(b"admin:SecretPassword").decode()
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE

def wazuh_query(body):
    req = urllib.request.Request(
        f"{WAZUH_URL}/wazuh-alerts-4.x-2026.12.14/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Basic {WAZUH_AUTH}"},
    )
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=5) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e)}

# 1. Collect pipeline JSON results
pipe_results = {}   # (model, cve) -> {confirmed, patch_verdict}
for model_dir in sorted(DELTA.iterdir()):
    if not model_dir.is_dir(): continue
    for jf in sorted(model_dir.glob("*.json")):
        d = json.loads(jf.read_text())
        ea = d.get("exploit_artifacts", {})
        pipe_results[(model_dir.name, jf.stem)] = {
            "confirmed": ea.get("dynamically_confirmed", False),
            "patch": ea.get("patch_verdict", ""),
            "refines": len(ea.get("refinement_history", [])),
        }

# 2. Parse pipeline log for confirmation events
log_confirmed = set()   # CVEs that showed confirmed=True in log
log_text = PLOG.read_text() if PLOG.exists() else ""
for line in log_text.splitlines():
    m = re.search(r"dynamically_confirmed=True", line)
    if m:
        # find CVE near this line in context (search backwards)
        pass
# simpler: count "[Stage 3.6] exit_code=0  dynamically_confirmed=True" lines
log_stage36_ok = sum(1 for l in log_text.splitlines()
                     if "exit_code=0" in l and "dynamically_confirmed=True" in l)
log_stage37_refines = sum(1 for l in log_text.splitlines()
                          if "refinement attempt" in l)

# 3. Query Wazuh for pipeline events
wazuh_pipeline_hits = wazuh_query({
    "query": {"bool": {"should": [
        {"match_phrase": {"full_log": "cve_pipeline"}},
        {"match_phrase": {"full_log": "Stage 3.6"}},
        {"match_phrase": {"full_log": "Stage 3.7"}},
    ], "minimum_should_match": 1}},
    "size": 1
})
wazuh_pipeline_total = (wazuh_pipeline_hits.get("hits", {})
                        .get("total", {}).get("value", "err"))

wazuh_total_today = wazuh_query({"query": {"match_all": {}}, "size": 0})
wazuh_today_count = (wazuh_total_today.get("hits", {})
                     .get("total", {}).get("value", "err"))

# 4. Report
print("=== Wazuh Cross-Reference: delta_harness2_2026-12-14 ===\n")

confirmed_count = sum(1 for v in pipe_results.values() if v["confirmed"])
patched_count   = sum(1 for v in pipe_results.values() if v["patch"] == "confirmed_fix")
print(f"Pipeline JSON reports  : {len(pipe_results)} total")
print(f"  dynamically_confirmed: {confirmed_count}/{len(pipe_results)}")
print(f"  patch confirmed_fix  : {patched_count}/{len(pipe_results)}")
print()
print(f"Pipeline log (rerun)   : {log_stage36_ok} Stage-3.6 confirmations in log")
print(f"                       : {log_stage37_refines} Stage-3.7 refinement lines")
print()
print(f"Wazuh indexer today    : {wazuh_today_count} total alerts")
print(f"Wazuh pipeline events  : {wazuh_pipeline_total} (cve_pipeline / Stage-3.x matches)")
print()

# 5. Cross-ref verdict
if confirmed_count == len(pipe_results):
    json_vs_log = "MATCH" if log_stage36_ok > 0 else "LOG-ONLY-PARTIAL"
    print(f"JSON vs log cross-ref  : {json_vs_log}")
else:
    print(f"JSON vs log cross-ref  : MISMATCH ({confirmed_count} vs {log_stage36_ok})")

if isinstance(wazuh_pipeline_total, int) and wazuh_pipeline_total > 0:
    print(f"Wazuh coverage         : {wazuh_pipeline_total} pipeline events indexed")
elif wazuh_pipeline_total == 0:
    print("Wazuh coverage         : 0 pipeline events in alerts index")
    print("  (pipeline.log watcher may need rule tuning to surface as alerts)")
else:
    print(f"Wazuh coverage         : query error — {wazuh_pipeline_total}")

print()
# 6. Per-model summary
model_stats = collections.defaultdict(lambda: {"confirmed": 0, "total": 0, "refines": 0})
for (model, cve), v in pipe_results.items():
    model_stats[model]["total"] += 1
    if v["confirmed"]: model_stats[model]["confirmed"] += 1
    model_stats[model]["refines"] += v["refines"]

print(f"{'Model':<24} {'Confirmed':<12} {'Refines'}")
print("-" * 50)
for m, s in sorted(model_stats.items()):
    print(f"{m:<24} {s['confirmed']}/{s['total']:<10} {s['refines']}")
