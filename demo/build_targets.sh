#!/usr/bin/env bash
# Builds isolated venvs for the two demo CVE targets.
# Packages are pinned; runs offline after first build.
set -euo pipefail
FYP="$(cd "$(dirname "$0")/.." && pwd)"

build_venv() {
  local cve=$1 pkg=$2 vuln_ver=$3 fix_ver=$4
  local base="$FYP/real_upstream_case/$cve"
  echo "==> $cve  vuln=$vuln_ver  fix=$fix_ver"
  if [ ! -d "$base/venv_vulnerable" ]; then
    python3 -m venv "$base/venv_vulnerable"
    "$base/venv_vulnerable/bin/pip" install -q "django>=4.2,<5.0" "${pkg}==${vuln_ver}" --no-deps
  else echo "    venv_vulnerable exists, skipping"; fi
  if [ ! -d "$base/venv_patched" ]; then
    python3 -m venv "$base/venv_patched"
    "$base/venv_patched/bin/pip" install -q "django>=4.2,<5.0" "${pkg}==${fix_ver}" --no-deps
  else echo "    venv_patched exists, skipping"; fi
}

build_venv CVE-2026-27602 modoboa 2.6.0 2.7.1
build_venv CVE-2026-78683 nltk    3.9.4  3.10.0
echo "==> Target environments ready."
