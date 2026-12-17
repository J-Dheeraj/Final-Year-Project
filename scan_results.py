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
import math
from tempfile import NamedTemporaryFile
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


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def read_json(raw, path):
    try:
        return json.loads(raw, object_pairs_hook=unique_keys)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc


def observation(path):
    raw = path.read_bytes()
    doc = read_json(raw, path)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: expected a JSON object")
    if doc.get("cve_id", path.stem) != path.stem:
        raise ValueError(f"{path}: conflicting CVE ID")
    data = doc.get("exploit_artifacts", doc)
    if not isinstance(data, dict) or type(data.get("dynamically_confirmed")) is not bool:
        raise ValueError(f"{path}: missing or invalid confirmation flag")
    if data.get("cve_id", path.stem) != path.stem:
        raise ValueError(f"{path}: conflicting nested CVE ID")
    if doc.get("errors"):
        raise ValueError(f"{path}: unresolved report errors")
    verdict = data.get("patch_verdict")
    if verdict is not None and not isinstance(verdict, str):
        raise ValueError(f"{path}: invalid patch verdict")
    return dict(source=path.as_posix(), sha256=hashlib.sha256(raw).hexdigest(),
                confirmed=data["dynamically_confirmed"], verdict=verdict or "unreported")


def audit(root, expected=()):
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
    if expected:
        missing = sorted(set(expected) - models.keys())
        extra = sorted(models.keys() - set(expected))
        if missing or extra:
            raise ValueError(f"{root}: missing models {missing}, unexpected models {extra}")
    return dict(schema_version=1, experiment=root.as_posix(), models=models)


def wilson(successes, n):
    """Descriptive 95% Wilson interval for observed binary outcomes."""
    z = 1.959963984540054
    p = successes / n
    center = successes + z*z/2
    margin = z * math.sqrt(n*p*(1-p) + z*z/4)
    return max(0, (center-margin)/(n+z*z)), min(1, (center+margin)/(n+z*z))


def save_inventory(path, reports):
    """Publish only complete inventories, never overwrite an existing baseline."""
    import os

    payload = json.dumps(reports, indent=2, sort_keys=True, allow_nan=False) + "\n"
    tmp = NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(tmp.name)
    try:
        with tmp:
            tmp.write(payload.encode("utf-8"))
        if os.name == "nt":
            temp.rename(path)  # Windows rename refuses an existing destination.
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def table(report):
    print("##", report["experiment"])
    print("| Model | Coverage | Confirmed/observed | Observed 95% Wilson | Confirmed/planned | Patch verdict counts | Missing |")
    print("|---|---|---|---|---|---|---|")
    for name, row in report["models"].items():
        n, total, yes = row["observed"], row["planned"], row["confirmed"]
        counts = ", ".join(f"{k}={v}" for k, v in sorted(row["verdicts"].items()))
        missing = ", ".join(row["missing"]) or "none"
        low, high = wilson(yes, n)
        print(f"| {name} | {n}/{total} | {yes}/{n} | {low:.1%} to {high:.1%} | {yes}/{total} | {counts} | {missing} |")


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
