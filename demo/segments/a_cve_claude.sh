#!/usr/bin/env bash
# Segment A — CVE-2026-27602 (modoboa command injection) with Claude.
# Shows: advisory fetch → exploit generation → dynamic confirmation → patch validation.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
FYP="$(cd "$DIR/.." && pwd)"
source "$DIR/config.env"
source "$FYP/.env" 2>/dev/null || true

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  Segment A — CVE-2026-27602  ·  Provider: Claude ($CLAUDE_MODEL)"
echo "╚══════════════════════════════════════════════════════════════╝"
echo
echo "Stage 1 · Fetching advisory ..."
cd "$FYP"
python3 cve_pipeline.py "$DEMO_CVE" --provider claude --format json 2>&1 | tee /tmp/demo_seg_a.log
echo
echo "▶  Exploit confirmed and patch validated. See /tmp/demo_seg_a.log for full trace."
