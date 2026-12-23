"""Generate reproducible December three-provider tables and a historical index."""
import argparse
import csv
from io import StringIO
from pathlib import Path

from evidence_io import read_json
from study_rosters import require_pairs

PROVIDERS = {
    "Claude": "real_upstream_case/claude_harness_results.json",
    "Ollama": "real_upstream_case/ollama_harness_results.json",
    "GPT":    "real_upstream_case/gpt_harness_results.json",
}

STATUSES = ["EXPLOITED", "NOT_EXPLOITED", "INCOMPATIBLE", "NO_TARGET_APP"]


def load_provider(path: Path) -> dict:
    raw = read_json(path.read_bytes(), path)
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: expected a provider object")
    for name in ("models", "cves"):
        roster = raw.get(name)
        if (not isinstance(roster, list) or not roster
                or not all(isinstance(v, str) and v.strip() for v in roster)
                or len(set(roster)) != len(roster)):
            raise ValueError(f"{path}: invalid {name} roster")
    results = raw.get("results")
    if not isinstance(results, dict) or set(results) != set(raw["models"]):
        raise ValueError(f"{path}: model roster mismatch")
    for model, row in results.items():
        if not isinstance(row, dict) or set(row) != set(raw["cves"]):
            raise ValueError(f"{path}: case roster mismatch for {model}")
    counts = count_statuses(results)
    if "total_exploited" in raw and (type(raw["total_exploited"]) is not int
                                     or raw["total_exploited"] != counts["EXPLOITED"]):
        raise ValueError(f"{path}: inconsistent positive count")
    return results


def count_statuses(results: dict) -> dict:
    counts = {s: 0 for s in STATUSES}
    counts["TOTAL"] = 0
    for model_data in results.values():
        for record in model_data.values():
            if not isinstance(record, dict):
                raise ValueError("expected a record object")
            status = record.get("status", "")
            counts["TOTAL"] += 1
            if status in STATUSES:
                run = record.get("run_result")
                if run is not None and (not isinstance(run, dict)
                                        or status not in STATUSES[:2]
                                        or run.get("exploited") is not (status == "EXPLOITED")):
                    raise ValueError("status conflicts with execution result")
                counts[status] += 1
            else:
                raise ValueError(f"unrecognised status {status!r}")
    return counts


def render(root: Path) -> dict:
    index = StringIO()
    writer = csv.writer(index, lineterminator="\n")
    writer.writerow(["provider", "model", "cve", "status", "has_run_result"])

    summary_rows = []
    header = ["Provider", "Models", "CVEs", "Pairs", "Exploited",
              "Not Exploited", "Incompatible", "No Target", "Binary", "Positive rate"]
    summary_rows.append(header)

    total_counts = {s: 0 for s in STATUSES}
    total_counts["TOTAL"] = 0
    all_models: set = set()
    catalogue = None

    for label, rel_path in PROVIDERS.items():
        results = load_provider(root / rel_path)
        require_pairs(label, ((name, case) for name, row in results.items() for case in row))
        counts = count_statuses(results)
        models = list(results.keys())
        all_models.update(models)
        cves = list(next(iter(results.values())).keys()) if results else []
        if catalogue is None:
            catalogue = set(cves)
        if set(cves) != catalogue:
            raise ValueError(f"{label}: different case catalogue")

        for model, model_data in results.items():
            for cve, record in model_data.items():
                writer.writerow([
                    label, model, cve,
                    record.get("status", ""),
                    bool(record.get("run_result")),
                ])

        binary = counts["EXPLOITED"] + counts["NOT_EXPLOITED"]
        pos_rate = f"{counts['EXPLOITED']}/{binary}" if binary > 0 else "0/0"
        summary_rows.append([
            label, len(models), len(cves), counts["TOTAL"],
            counts["EXPLOITED"], counts["NOT_EXPLOITED"],
            counts["INCOMPATIBLE"], counts["NO_TARGET_APP"],
            binary, pos_rate,
        ])
        for s in STATUSES:
            total_counts[s] += counts[s]
        total_counts["TOTAL"] += counts["TOTAL"]

    total_binary = total_counts["EXPLOITED"] + total_counts["NOT_EXPLOITED"]
    summary_rows.append([
        "Total", len(all_models), len(catalogue), total_counts["TOTAL"],
        total_counts["EXPLOITED"], total_counts["NOT_EXPLOITED"],
        total_counts["INCOMPATIBLE"], total_counts["NO_TARGET_APP"],
        total_binary,
        f"{total_counts['EXPLOITED']}/{total_binary}" if total_binary > 0 else "0/0",
    ])

    md = ["# December 2026 three-provider evidence summary", ""]
    for i, row in enumerate(summary_rows):
        md.append("| " + " | ".join(map(str, row)) + " |")
        if i == 0:
            md.append("|" + "---|" * len(row))
    md.extend([
        "",
        "Pairs = models x CVEs per provider. Binary counts EXPLOITED and NOT_EXPLOITED only.",
        "Positive rate = EXPLOITED / binary pairs. Incompatible and No Target are not included",
        "in the binary denominator. The three Ollama EXPLOITED records were initially",
        "archived without nested execution results; run_result has been backfilled from",
        "per-model run directories. The two CVE-2026-78683 entries share identical PoC",
        "scripts (843 bytes), suggesting possible artifact reuse by the harness.",
    ])

    tex_rows = list(zip(*summary_rows, strict=True))
    tex = [r"\begin{tabular}{lrrrr}", r"\hline"]
    for i, row in enumerate(tex_rows):
        tex.append(" & ".join(map(str, row)).replace("%", r"\%") + r" \\")
        if i == 0:
            tex.append(r"\hline")
    tex.extend([r"\hline", r"\end{tabular}"])

    return {
        "december.csv": index.getvalue(),
        "december.md": "\n".join(md) + "\n",
        "december.tex": "\n".join(tex) + "\n",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    out = Path("docs/evidence")
    for name, content in render(args.root).items():
        target = out / name
        if args.check:
            if not target.exists() or target.read_text(encoding="utf-8") != content:
                parser.error(f"stale or missing {target}")
        else:
            out.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    main()
