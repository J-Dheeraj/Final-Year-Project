#!/usr/bin/env bash
# Segment D — free5GC reachability + DELETE handler exploit (CVE-2026-40246).
# Requires Docker and the free5GC deployment to be running.
set -euo pipefail
FYP="$(cd "$(dirname "$0")/../.." && pwd)"

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  Segment D — free5GC  ·  CVE-2026-40246 DELETE handler      ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo

cd "$FYP/free5gc_full_deployment"

# Check Docker is reachable
if ! docker info > /dev/null 2>&1; then
  echo "ERROR: Docker not running. Start Docker Desktop or: sudo systemctl start docker"
  exit 1
fi

echo "--- Reachability report (rule-based classifier on real UDR source) ---"
if [ -f "$FYP/scan_results.py" ]; then
  python3 "$FYP/scan_results.py" --format summary 2>/dev/null || \
    echo "(scan_results.py not in summary mode — see docs/evidence/ for reachability logs)"
fi

echo
echo "--- Runtime: free5GC deployment status ---"
docker compose ps 2>/dev/null || docker-compose ps 2>/dev/null || \
  echo "(Docker Compose not running — start with: cd free5gc_full_deployment && docker compose up -d)"

echo
echo "--- Evidence bundle for CVE-2026-40246 DELETE handler ---"
EVIDENCE="$FYP/docs/evidence"
if [ -d "$EVIDENCE" ]; then
  ls "$EVIDENCE"/*.json "$EVIDENCE"/*.log 2>/dev/null | head -10 || \
    echo "Evidence at $EVIDENCE"
fi
echo
echo "▶  For a live HTTP exploit demonstration, start the deployment first:"
echo "   cd free5gc_full_deployment && docker compose up -d"
echo "   Then exercise the DELETE handler via the harness in free5gc_runtime_case/"
