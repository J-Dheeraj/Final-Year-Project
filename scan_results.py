"""Audit archived experiment reports offline, from the repository root.

Use --experiment reports/NAME to select one cohort. Defaults cover the two September comparison cohorts. Each root holds MODEL/CVE-ID.json files. Only discovered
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
import math
from pathlib import Path

from evidence_io import read_json, save_inventory
from study_reporting import report_input

REPORT_ROOTS = [
    "reports/multi_model_comparison_2026-09-23",
    "reports/model_comparison_pilot_2026-09-25",
]
CVE_IDS = {
    "CVE-2026-23949", "CVE-2026-27602", "CVE-2026-42208",
    "CVE-2026-46492", "CVE-2026-54729", "CVE-2026-78683",
}


def observation(path):
    raw = path.read_bytes()
    doc = read_json(raw, path)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: expected a JSON object")
    if doc.get("cve_id", path.stem) != path.stem:
        raise ValueError(f"{path}: conflicting CVE ID")
    issues = []
    for field, stage in (("advisory", "advisory"), ("analysis", "analysis"), ("ssrf_probe", "probe")):
        if field in doc and doc[field] is not None:
            parsed = report_input(doc[field], stage, issues)
            if parsed.get("cve_id", path.stem) != path.stem:
                issues.append(f"{stage}: conflicting CVE ID")
    if issues:
        raise ValueError(f"{path}: {', '.join(issues)}")
    data = doc.get("exploit_artifacts", doc)
    if not isinstance(data, dict) or "dynamically_confirmed" not in data or (
            data["dynamically_confirmed"] is not None and type(data["dynamically_confirmed"]) is not bool):
        raise ValueError(f"{path}: missing or invalid confirmation flag")
    if data.get("cve_id", path.stem) != path.stem:
        raise ValueError(f"{path}: conflicting nested CVE ID")
    for record in (doc, data):
        model = record.get("generation_model")
        if model is not None and (not isinstance(model, str) or
                                  model.replace(":", "_") != path.parent.name.replace(":", "_")):
            raise ValueError(f"{path}: model identity mismatch")
        if record.get("stages_failed"):
            raise ValueError(f"{path}: failed stages")
    if doc.get("errors"):
        raise ValueError(f"{path}: unresolved report errors")
    verdict = data.get("patch_verdict")
    if verdict is not None and not isinstance(verdict, str):
        raise ValueError(f"{path}: invalid patch verdict")
    attempted, validated = data.get("patch_attempted"), data.get("patch_validated")
    if any(v is not None and type(v) is not bool for v in (attempted, validated)):
        raise ValueError(f"{path}: invalid patch flag")
    if validated is True and attempted is not True:
        raise ValueError(f"{path}: validation without attempt")
    if verdict in ("confirmed_fix", "heuristic_fix_screened") and attempted is not True:
        raise ValueError(f"{path}: positive verdict without attempt")
    if verdict == "confirmed_fix" and validated is not True:
        raise ValueError(f"{path}: unsupported confirmed fix")
    if data.get("dynamically_confirmed") is False and verdict in ("confirmed_fix", "heuristic_fix_screened"):
        raise ValueError(f"{path}: positive fix verdict requires confirmed exploitation")
    review = validated is True and verdict not in ("confirmed_fix", "heuristic_fix_screened")
    return dict(attempted=attempted, validated=validated, review_required=review,
                pipeline_id=doc.get("pipeline_id"), run_id=doc.get("run_id"),
                collected=doc.get("generated_at"), source=path.as_posix(), sha256=hashlib.sha256(raw).hexdigest(),
                confirmed=data["dynamically_confirmed"], verdict=verdict or "unreported")


def audit(root, expected=()):
    models = {}
    pipeline_ids = {}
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
            rec = observation(path)
            pid = rec.get("pipeline_id")
            if pid is not None:
                if pid in pipeline_ids:
                    raise ValueError(
                        f"{path}: duplicate pipeline_id {pid!r} also in {pipeline_ids[pid]}"
                    )
                pipeline_ids[pid] = rec["source"]
            cases[key] = rec
        if cases:
            unknown = sorted(k for k, v in cases.items() if v["confirmed"] is None)
            models[folder.name] = dict(
                planned=len(CVE_IDS), observed=len(cases) - len(unknown), missing=sorted(CVE_IDS - cases.keys()),
                confirmed=sum(row["confirmed"] is True for row in cases.values()),
                verdicts=dict(Counter(row["verdict"] for row in cases.values())), cases=cases)
            if unknown:
                models[folder.name]["indeterminate"] = unknown
    if not models:
        raise ValueError(f"{root}: no matching records")
    if expected:
        missing = sorted(set(expected) - models.keys())
        extra = sorted(models.keys() - set(expected))
        if missing or extra:
            raise ValueError(f"{root}: missing models {missing}, unexpected models {extra}")
    return dict(schema_version=2, experiment=root.as_posix(), models=models)


def wilson(successes, n):
    """Descriptive 95% Wilson interval for observed binary outcomes."""
    z = 1.959963984540054
    p = successes / n
    center = successes + z*z/2
    margin = z * math.sqrt(n*p*(1-p) + z*z/4)
    return max(0, (center-margin)/(n+z*z)), min(1, (center+margin)/(n+z*z))


def table(report):
    print("##", report["experiment"])
    print("| Model | Coverage | Confirmed/observed | Observed 95% Wilson | Confirmed/planned | Patch verdict counts | Missing | Indeterminate |")
    print("|---|---|---|---|---|---|---|---|")
    for name, row in report["models"].items():
        n, total, yes = row["observed"], row["planned"], row["confirmed"]
        flagged = [k for k, v in row["cases"].items() if v["review_required"]]
        counts = ", ".join(f"{k}={v}" for k, v in sorted(row["verdicts"].items()))
        if flagged:
            counts += " (review " + ", ".join(flagged) + ")"
        missing = ", ".join(row["missing"]) or "none"
        unknown = ", ".join(row.get("indeterminate", [])) or "none"
        rate = interval = "N/A"
        if n:
            low, high = wilson(yes, n)
            rate, interval = f"{yes}/{n}", f"{low:.1%} to {high:.1%}"
        print(f"| {name} | {n}/{total} | {rate} | {interval} | {yes}/{total} | {counts} | {missing} | {unknown} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", type=Path, help="one directory containing model folders")
    parser.add_argument("--json", action="store_true", help="emit evidence inventory with SHA-256")
    parser.add_argument("--verify", type=Path, help="compare against a saved JSON inventory")
    parser.add_argument("--expect-model", action="append", default=[], help="repeat for the full roster")
    parser.add_argument("--require-complete", action="store_true", help="require every planned case and model")
    parser.add_argument("--save", type=Path, help="publish a new inventory without replacing existing files")
    args = parser.parse_args()
    if args.expect_model and not args.experiment:
        parser.error("--expect-model requires --experiment")
    if args.require_complete and not args.expect_model:
        parser.error("--require-complete requires an explicit model roster")
    roots = [args.experiment] if args.experiment else list(map(Path, REPORT_ROOTS))
    try:
        reports = [audit(root, args.expect_model) for root in roots]
        if args.require_complete:
            for name, row in reports[0]["models"].items():
                for case, entry in row["cases"].items():
                    if entry["review_required"]:
                        parser.error(f"{name}/{case}: inconsistent validation fields")
                if row.get("indeterminate"):
                    parser.error(f"{name}: indeterminate {row['indeterminate']}")
                if row["missing"]:
                    parser.error(f"{name}: missing {row['missing']}")
        if args.verify and json.dumps(reports, sort_keys=True) != json.dumps(
                read_json(args.verify.read_bytes(), args.verify), sort_keys=True):
            parser.error("evidence differs from the supplied inventory")
        if args.save:
            save_inventory(args.save, reports)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(reports, indent=2, sort_keys=True))
    else:
        for report in reports:
            table(report)


if __name__ == "__main__":
    main()
