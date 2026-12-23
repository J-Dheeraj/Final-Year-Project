# FYP Live Demo — Setup Guide

**"Agentic AI for Vulnerability Confirmation and Patch Validation in Open-Source Software"**  
Dheeraj · NTU CCDS · Submission tag `v1.0-submission`

This directory contains everything needed to run the demo on any machine.  
Designed to remain runnable for at least six months from Dec 2026.

---

## Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| Python | 3.10+ | `apt install python3.10` or pyenv |
| Docker | 24+ | https://docs.docker.com/engine/install/ |
| Ollama | 0.4+ | `curl -fsSL https://ollama.com/install.sh \| sh` |
| Git | any | `apt install git` |

Anthropic API key for the Claude segment: https://console.anthropic.com/settings/api-keys — load $5–10 credit.

---

## 1 — Clone and set up

```bash
git clone https://github.com/J-Dheeraj/Final-Year-Project.git fyp
cd fyp
git checkout v1.0-submission      # pin to reviewed thesis snapshot

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env — fill in ANTHROPIC_API_KEY at minimum
```

---

## 2 — Pull Ollama models (offline-first)

```bash
bash demo/pull_models.sh
```

Pulls `llama3.2:3b` and `qwen3:8b` (~4 GB). After first pull the demo runs fully offline for Ollama segments.

---

## 3 — Build CVE target environments

```bash
bash demo/build_targets.sh
```

Creates isolated venvs with pinned vulnerable and patched package versions for CVE-2026-27602 (modoboa) and CVE-2026-78683 (nltk). Runs offline after first build.

---

## 4 — Run the demo

```bash
bash demo/demo.sh           # full ordered script with commentary
```

Or individual segments:

```bash
bash demo/segments/a_cve_claude.sh      # Segment A: CVE-2026-27602 with Claude
bash demo/segments/b_cve_ollama.sh      # Segment B: same CVE with Ollama
bash demo/segments/c_multimodel_table.sh # Segment C: multi-model comparison table
bash demo/segments/d_free5gc.sh         # Segment D: free5GC reachability + DELETE exploit
```

---

## 5 — Fallback recordings

If live execution fails during the presentation, play a pre-recorded session:

```bash
pip install asciinema
asciinema play demo/recordings/segment_a_cve_claude.cast
```

Record a new cast (do this before each major presentation):

```bash
asciinema rec demo/recordings/segment_a_cve_claude.cast \
  -- bash demo/segments/a_cve_claude.sh
```

---

## Model deprecation

If a Claude model is deprecated, edit `demo/config.env`:

```
CLAUDE_MODEL=claude-sonnet-4-6
OLLAMA_MODEL_FAST=llama3.2:3b
OLLAMA_MODEL_SHOW=qwen3:8b
```

Anthropic posts deprecation notices at https://docs.anthropic.com/en/api/deprecations with ≥6 months' notice. Check there if a demo segment fails with a model-not-found error.

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `ANTHROPIC_API_KEY not set` | Edit `.env`, run `export $(grep -v '^#' .env \| xargs)` |
| `ollama: command not found` | `curl -fsSL https://ollama.com/install.sh \| sh` |
| `model not found` | `bash demo/pull_models.sh` |
| Port 5100 already in use | `kill $(lsof -ti :5100)` |
| Docker not reachable | `sudo systemctl start docker` |
