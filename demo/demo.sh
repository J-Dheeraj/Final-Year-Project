#!/usr/bin/env bash
# FYP Live Demo — ordered presentation script.
# Edit demo/config.env to change model names if deprecated.
# Run individual segments: bash demo/segments/a_cve_claude.sh
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
FYP="$(cd "$DIR/.." && pwd)"
source "$DIR/config.env"

pause() { echo; read -rp "── Press Enter for next segment ──" _; echo; }

echo "════════════════════════════════════════════════════════════════"
echo "  FYP Live Demo  |  $(date '+%Y-%m-%d')  |  v1.0-submission"
echo "  Agentic AI for Vulnerability Confirmation & Patch Validation"
echo "════════════════════════════════════════════════════════════════"
echo

# ── Pre-flight ────────────────────────────────────────────────────
echo "Pre-flight checks ..."
source "$FYP/.env" 2>/dev/null || true
[ -n "${ANTHROPIC_API_KEY:-}" ] || { echo "WARN: ANTHROPIC_API_KEY not set — Claude segment will fail"; }
curl -s "$OLLAMA_URL/api/tags" > /dev/null 2>&1 && echo "Ollama: OK" || echo "WARN: Ollama not running (Segment B will fail)"
echo

# ── Segment A: CVE with Claude ───────────────────────────────────
pause
bash "$DIR/segments/a_cve_claude.sh"

# ── Segment B: same CVE with Ollama ──────────────────────────────
pause
bash "$DIR/segments/b_cve_ollama.sh"

# ── Segment C: multi-model comparison table ───────────────────────
pause
bash "$DIR/segments/c_multimodel_table.sh"

# ── Segment D: free5GC ───────────────────────────────────────────
pause
bash "$DIR/segments/d_free5gc.sh"

echo
echo "════════════════════════════════════════════════════════════════"
echo "  Demo complete."
echo "════════════════════════════════════════════════════════════════"
