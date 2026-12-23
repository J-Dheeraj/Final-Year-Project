#!/usr/bin/env bash
# Segment C — show pre-computed December multi-model comparison table.
# No live LLM calls — reads from the archived evidence CSV.
set -euo pipefail
FYP="$(cd "$(dirname "$0")/../.." && pwd)"

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  Segment C — Multi-model comparison  (December 2026 study)  ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo
cd "$FYP"
# Print the LaTeX-formatted comparison tables as plain text
python3 december_tables.py --format text 2>/dev/null || \
  python3 -c "
import csv, sys
path = 'docs/evidence/december.csv'
with open(path) as f:
    rows = list(csv.DictReader(f))
print(f'December study: {len(rows)} model-case records')
providers = {}
for r in rows:
    p = r.get('provider','?')
    providers[p] = providers.get(p,0) + 1
for p,n in sorted(providers.items()):
    print(f'  {p}: {n} records')
print()
confirmed = sum(1 for r in rows if r.get('dynamically_confirmed','').lower()=='true')
print(f'Dynamically confirmed: {confirmed}/{len(rows)} = {100*confirmed//len(rows)}%')
"
echo
echo "▶  Full table in docs/evidence/december.csv  |  TikZ chart: free5gc_full_deployment/figures/hosted_cost.tex"
