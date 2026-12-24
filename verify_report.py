"""Verify PDF text, chart inputs and release digests without running experiments."""
import argparse
import csv
import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DOC = ROOT / "free5gc_full_deployment"
STEM = DOC / "FYP_Report_main_upgraded"
MANIFEST = DOC / "report_checksums.json"


def hashes():
    sources = [STEM.with_suffix(s) for s in (".tex", ".pdf")]
    sources += [DOC / "figures" / f for f in ("rounds.tex", "hosted_cost.tex", "architecture.png",
                                             "interpreter_branch.png", "model_backend.png")]
    sources += [ROOT / "docs/evidence" / f for f in ("september.csv", "december.csv")]
    result = {}
    for path in sources:
        data = path.read_bytes()
        if path.suffix in (".tex", ".csv"):
            data = data.replace(b"\r\n", b"\n")
        result[path.relative_to(ROOT).as_posix()] = hashlib.sha256(data).hexdigest()
    return result


def check_text(text):
    lines = [" ".join(line.split()) for line in text.splitlines()]
    with (ROOT / "docs/evidence/december.csv").open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    for label in ("Claude", "Ollama", "GPT", "Total"):
        counts = Counter(r["status"] for r in rows if label in ("Total", r["provider"]))
        cells = [counts[k] for k in ("EXPLOITED", "NOT_EXPLOITED", "INCOMPATIBLE", "NO_TARGET_APP")]
        expected = " ".join([label, *map(str, cells), str(sum(counts.values()))])
        candidates = [line for line in lines if line.startswith(label + " ")
                      and len(line.split()) == 6 and all(v.isdigit() for v in line.split()[1:])]
        if candidates != [expected]:
            raise ValueError(f"missing or stale PDF row for {label} (also check duplicates)")
    if "Total (36 runs) 36/36 27 8 1 $33.18*" not in lines:
        raise ValueError("hosted totals missing or stale")
    for label in ("Estimated cost for six cases (USD)", "Positive cases out of six"):
        if label not in lines:
            raise ValueError(f"missing chart axis {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true", help="refresh digests after a reviewed local build")
    args = parser.parse_args()
    subprocess.run([sys.executable, str(DOC / "figures/generate_result_plots.py"), "--check"], check=True)
    data = subprocess.check_output(["pdftotext", "-layout", "-enc", "UTF-8", str(STEM.with_suffix(".pdf")), "-"])
    text = data.decode("utf-8")
    check_text(text)
    for identifier in ("LAPTOP-", "C:\\Users\\", "/home/"):
        if identifier in text:
            raise ValueError("review local machine or account information in the PDF")
    current = hashes()
    if args.record:
        MANIFEST.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    elif current != json.loads(MANIFEST.read_text(encoding="utf-8")):
        raise SystemExit("Report release has changed. Rebuild and review before refreshing digests.")
    print("PDF evidence rows, figure inputs and release digests verified.")


if __name__ == "__main__":
    main()
