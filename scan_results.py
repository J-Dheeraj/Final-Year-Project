"""Audit archived experiment reports offline, from the repository root.

Use --experiment reports/NAME to select one cohort. Without it all listed
roots must exist. Each root holds MODEL/CVE-ID.json files. Only discovered
models and the six study CVEs are included. Check the expected model list
separately. Observed means a parseable record with a boolean confirmation flag,
not proof of completion. Verdict strings are preserved as recorded.

Save --json output outside the model folders and pass --verify FILE with the
same cohort and working directory to check for drift. Keep the original
inventory in trusted storage. Hashes alone cannot authenticate old claims.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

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


def observation(path):
    raw = path.read_bytes()
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: expected a JSON object")
    if doc.get("cve_id", path.stem) != path.stem:
        raise ValueError(f"{path}: conflicting CVE ID")
    data = doc.get("exploit_artifacts", doc)
    if not isinstance(data, dict) or type(data.get("dynamically_confirmed")) is not bool:
        raise ValueError(f"{path}: missing or invalid confirmation flag")
    verdict = data.get("patch_verdict")
    if verdict is not None and not isinstance(verdict, str):
        raise ValueError(f"{path}: invalid patch verdict")
    return dict(source=path.as_posix(), sha256=hashlib.sha256(raw).hexdigest(),
                confirmed=data["dynamically_confirmed"], verdict=verdict or "unreported")


def audit(root):
    models = {}
    for folder in sorted(root.iterdir()):
        if not folder.is_dir():
            continue
        cases = {}
        for path in sorted(folder.glob("*.json")):
            if path.stem.upper() not in CVE_IDS:
                continue
            key = path.stem.upper()
            if key in cases:
                raise ValueError(f"{folder}: duplicate {key}")
            cases[key] = observation(path)
        if cases:
            models[folder.name] = dict(
                planned=len(CVE_IDS), observed=len(cases), missing=sorted(CVE_IDS - cases.keys()),
                confirmed=sum(row["confirmed"] for row in cases.values()),
                verdicts=dict(Counter(row["verdict"] for row in cases.values())), cases=cases)
    if not models:
        raise ValueError(f"{root}: no matching records")
    return dict(schema_version=1, experiment=root.as_posix(), models=models)


def table(report):
    print("##", report["experiment"])
    print("| Model | Coverage | Confirmed/observed | Confirmed/planned | Patch verdict counts | Missing |")
    print("|---|---|---|---|---|---|")
    for name, row in report["models"].items():
        n, total, yes = row["observed"], row["planned"], row["confirmed"]
        counts = ", ".join(f"{k}={v}" for k, v in sorted(row["verdicts"].items()))
        missing = ", ".join(row["missing"]) or "none"
        print(f"| {name} | {n}/{total} | {yes}/{n} | {yes}/{total} | {counts} | {missing} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", type=Path, help="one directory containing model folders")
    parser.add_argument("--json", action="store_true", help="emit evidence inventory with SHA-256")
    parser.add_argument("--verify", type=Path, help="compare against a saved JSON inventory")
    args = parser.parse_args()
    roots = [args.experiment] if args.experiment else list(map(Path, REPORT_ROOTS))
    try:
        reports = [audit(root) for root in roots]
        if args.verify and reports != json.loads(args.verify.read_text(encoding="utf-8")):
            parser.error("evidence differs from the supplied inventory")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(reports, indent=2, sort_keys=True))
    else:
        for report in reports:
            table(report)


if __name__ == "__main__":
    main()
