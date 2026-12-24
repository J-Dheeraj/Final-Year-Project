"""Render thesis charts as vector TeX. Read only archived measurements."""
import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def render():
    report = (HERE.parent / "FYP_Report_main_upgraded.tex").read_text(encoding="utf-8")
    rounds = re.findall(r"^Round (\d+) & (\d+)/(\d+)", report, re.M)
    if [r for r, _, _ in rounds] != list("12345") or any(t != "6" or int(n) > 6 for _, n, t in rounds):
        raise ValueError("unexpected round table")
    bars = [r"\begin{tikzpicture}[x=1.95cm,y=0.84cm,font=\small]",
            r"\foreach \y in {0,1,...,6}{\draw[black!16] (0.4,\y)--(5.6,\y);"
            r"\node[left] at (0.4,\y) {\y};}",
            r"\node[rotate=90] at (-0.22,3) {Positive cases out of six};"]
    for r, n, total in rounds:
        bars.append(rf"\fill[blue!55!black] ({r}-.27,0) rectangle ({r}+.27,{n});")
        bars.append(rf"\node[above] at ({r},{n}) {{{n}/{total}}};\node[below] at ({r},0) {{Round {r}}};")
    bars.append(r"\end{tikzpicture}")

    grouped = defaultdict(list)
    with (ROOT / "docs/evidence/september.csv").open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            if row["cohort"] != "Hosted":
                continue
            model = row["model"].removeprefix("claude-").replace("-", " ", 1).replace("-", ".").capitalize()
            if not re.fullmatch(r"(Haiku|Sonnet|Opus) \d+(?:\.\d+)?", model):
                raise ValueError("invalid display name")
            data = json.loads((ROOT / row["path"]).read_bytes())["exploit_artifacts"]
            cost = data["generation_cost_usd"] + data["patch_gen_cost_usd"]
            cost += sum(rev.get("revision_cost_usd") or 0 for rev in data["refinement_history"])
            grouped[model].append((row["case"], cost, data["patch_verdict"] == "confirmed_fix"))
    if len(grouped) != 6:
        raise ValueError("expected six hosted models")
    scatter = [r"\begin{tikzpicture}[x=1.02cm,y=2.55cm,font=\small]",
               r"\foreach \x in {0,2,...,10}{\draw[black!12] (\x,3.55)--(\x,5.4);"
               r"\node[below] at (\x,3.55) {\x};}",
               r"\foreach \y in {4,5}{\draw[black!30] (0,\y)--(10,\y);"
               r"\node[left] at (0,\y) {\y};}",
               r"\node[rotate=90] at (-.8,4.48) {Screening passes out of six};",
               r"\node at (5,3.16) {Estimated cost for six cases (USD)};"]
    for name, entries in sorted(grouped.items()):
        if len(entries) != 6 or len({r[0] for r in entries}) != 6:
            raise ValueError(name)
        cost = f"{sum(v for _, v, _ in entries):.2f}"
        count = sum(ok for _, _, ok in entries)
        cells = next(s.split(" & ") for s in report.splitlines() if s.startswith(name + " & 6/6 & "))
        if int(cells[2]) != count or cells[-1].strip(" \\$") != cost:
            raise ValueError(f"incorrect thesis row for {name}")
        anchor = "below left" if name == "Sonnet 5" else "above"
        scatter.append(rf"\fill[teal!75!black] ({cost},{count}) circle (3pt) node[{anchor},black] {{{name}}};")
    scatter.append(r"\end{tikzpicture}")
    return {"rounds.tex": "\n".join(bars) + "\n", "hosted_cost.tex": "\n".join(scatter) + "\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for filename, source in render().items():
        target = HERE / filename
        if args.check:
            if not target.exists() or target.read_text(encoding="utf-8") != source:
                parser.error(f"stale chart {filename}")
        else:
            target.write_text(source, encoding="utf-8", newline="\n")
