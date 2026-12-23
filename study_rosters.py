"""Frozen publication rosters for the December 2026 studies."""
from itertools import product

CASES = frozenset("CVE-2026-" + n for n in "23949 27602 42208 46492 54729 78683".split())
PROVIDER_MODELS = {
    "Claude": frozenset("claude-haiku-4-5 claude-sonnet-4-6 claude-sonnet-5 "
                        "claude-opus-4-6 claude-opus-4-7 claude-opus-4-8".split()),
    "Ollama": frozenset("llama3.2:1b llama3.2:3b qwen3:8b deepseek-r1:14b "
                        "devstral:24b qwen2.5-coder:32b".split()),
    "GPT": frozenset("gpt-4o gpt-4o-mini gpt-4.1 gpt-4.1-mini gpt-5.1 gpt-5.2 gpt-5.2-pro "
                     "gpt-5.3-codex gpt-5.4 gpt-5.4-mini gpt-5.4-nano gpt-5.4-pro gpt-5.5 "
                     "gpt-5.5-pro gpt-5.6-luna gpt-5.6-sol gpt-5.6-terra gpt-6-astra gpt-6-luna "
                     "gpt-6-sol gpt-6.1-sol gpt-6.1-terra gpt-6.2-astra gpt-6.2-sol gpt-6.3-astra".split()),
}


def require_pairs(provider, pairs):
    expected = set(product(PROVIDER_MODELS[provider], CASES))
    actual = set(pairs)
    if expected != actual:
        raise ValueError(f"{provider} roster mismatch: {len(expected - actual)} missing, "
                         f"{len(actual - expected)} unexpected")
