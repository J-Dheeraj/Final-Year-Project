"""Generate reproducible December three-provider tables and a historical index."""
import argparse
import csv
import json
from io import StringIO
from pathlib import Path

PROVIDERS = {
    "Claude": "real_upstream_case/claude_harness_results.json",
    "Ollama": "real_upstream_case/ollama_harness_results.json",
    "GPT":    "real_upstream_case/gpt_harness_results.json",
}

STATUSES = ["EXPLOITED", "NOT_EXPLOITED", "INCOMPATIBLE", "NO_TARGET_APP"]


def load_provider(path: Path) -> dict:
    with open(path) as f:
        raw = json.load(f)
    return raw.get("results", raw)


def count_statuses(results: dict) -> dict:
    counts = {s: 0 for s in STATUSES}
    counts["TOTAL"] = 0
    for model_data in results.values():
        for record in model_data.values():
            status = record.get("status", "")
            counts["TOTAL"] += 1
            if status in counts:
                counts[status] += 1
            elif status:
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

    for label, rel_path in PROVIDERS.items():
        results = load_provider(root / rel_path)
        counts = count_statuses(results)
        models = list(results.keys())
        all_models.update(models)
        cves = list(next(iter(results.values())).keys()) if results else []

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
        "Total", len(all_models), 6, total_counts["TOTAL"],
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
    tex = [r"\begin{tabular}{lrrrrrrrrl}", r"\hline"]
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
