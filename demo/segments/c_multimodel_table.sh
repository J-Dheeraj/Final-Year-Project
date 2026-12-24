#!/usr/bin/env bash
# Segment C displays archived results only. Stop if validation fails.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec "${PYTHON:-python3}" december_tables.py --format text
