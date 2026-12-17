"""Generate reproducible, aggregate September tables and a historical index."""
import argparse
import csv
from io import StringIO
from pathlib import Path

from scan_results import audit, REPORT_ROOTS

COHORTS = {
    "Local": "qwen2.5-coder_7b deepseek-coder-v2_16b qwen2.5-coder_1.5b codellama_13b llama3.1_8b qwen2.5-coder_3b gemma2_9b mistral_7b".split(),
    "Hosted": "claude-haiku-4-5 claude-opus-4-7 claude-opus-4-8 claude-opus-4-6 claude-sonnet-4-6 claude-sonnet-5".split(),
}


def summarize(rows, total):
    yes = sum(r["confirmed"] is True for r in rows)
    observed = sum(r["confirmed"] is not None for r in rows)
    return [total, observed, yes, total-observed, f"{yes/total:.1%} to {(yes+total-observed)/total:.1%}",
            sum(r["attempted"] is True for r in rows),
            sum(r["verdict"] == "confirmed_fix" for r in rows),
            sum(r["review_required"] for r in rows)]


def render(root):
    index = StringIO()
    writer = csv.writer(index, lineterminator="\n")
    writer.writerow(["cohort", "model", "case", "pipeline_id", "run_id", "collected", "path",
                     "sha256", "confirmed", "attempted", "validated", "historical_verdict", "review"])
    header = ["Cohort", "Planned", "Binary", "Positive", "Unknown", "Sensitivity range",
              "Attempted", "Legacy fixes", "Review"]
    rows = [header]
    for (label, roster), directory in zip(COHORTS.items(), REPORT_ROOTS, strict=True):
        folder = root / Path(directory).name
        models = audit(folder, roster)["models"]
        records = []
        for model, data in models.items():
            if data["missing"]:
                raise ValueError(f"{model}: missing {data['missing']}")
            for case, entry in data["cases"].items():
                records.append(entry)
                writer.writerow([label, model, case, entry["pipeline_id"], entry["run_id"],
                                 entry["collected"], f"{directory}/{model}/{case}.json",
                                 entry["sha256"], entry["confirmed"], entry["attempted"],
                                 entry["validated"], entry["verdict"], entry["review_required"]])
        rows.append([label, *summarize(records, sum(m["planned"] for m in models.values()))])
    md = ["# September 2026 evidence summary", ""]
    tex = [r"\begin{tabular}{lrr}", r"\hline"]
    for i, row in enumerate(rows):
        md.append("| " + " | ".join(map(str, row)) + " |")
        if i == 0:
            md.append("|" + "---|" * len(row))
    for i, row in enumerate(zip(*rows, strict=True)):
        tex.append(" & ".join(map(str, row)).replace("%", r"\%") + r" \\")
        if i == 0:
            tex.append(r"\hline")
    md.extend(["", "Binary counts true and false flags. Unknown counts null flags. The range assigns all unknowns first to negative and then to positive. It is a sensitivity analysis, not a confidence interval.",
               "", "Legacy fixes count recorded confirmed_fix labels only. The local archive lacks this field, so its zero cannot support a comparison of patch quality. Review flags indicate inconsistent historical validation evidence. Blank identifiers in the index were unavailable."])
    tex.extend([r"\hline", r"\end{tabular}"])
    return {"september.csv": index.getvalue(), "september.md": "\n".join(md)+"\n",
            "september.tex": "\n".join(tex)+"\n"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("reports"))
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
