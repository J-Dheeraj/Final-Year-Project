#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
source "$DIR/config.env"
echo "==> Pulling $OLLAMA_MODEL_FAST ..."
ollama pull "$OLLAMA_MODEL_FAST"
echo "==> Pulling $OLLAMA_MODEL_SHOW ..."
ollama pull "$OLLAMA_MODEL_SHOW"
echo "==> Done:"
ollama list
