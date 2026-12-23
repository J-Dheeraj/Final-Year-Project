#!/usr/bin/env bash
# Segment B — same CVE with Ollama (offline, no API key needed).
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
FYP="$(cd "$DIR/.." && pwd)"
source "$DIR/config.env"

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║  Segment B — CVE-2026-27602  ·  Provider: Ollama ($OLLAMA_MODEL_FAST)"
echo "╚══════════════════════════════════════════════════════════════╝"
echo
# Confirm Ollama is reachable
if ! curl -s "$OLLAMA_URL/api/tags" > /dev/null 2>&1; then
  echo "ERROR: Ollama not running. Start it with: ollama serve"; exit 1
fi
cd "$FYP"
python3 run_ollama_harness.py --models "$OLLAMA_MODEL_FAST" --cves "$DEMO_CVE" 2>&1 | tee /tmp/demo_seg_b.log
echo
echo "▶  Ollama segment complete. See /tmp/demo_seg_b.log"
