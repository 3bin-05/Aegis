"""
Brand lookalike / typosquat detection.

Static KNOWN_BRANDS lists have been fully removed per zero-hardcoding policy.
Brand impersonation is now evaluated dynamically by the Ollama LLM adjudicator,
which receives live RDAP/WHOIS organization data and DuckDuckGo web-search evidence.

This module is intentionally stubbed out. No hardcoded brand names, domains,
or keyword arrays exist here. The detect_brand_lookalike function always returns
None; real brand-spoofing analysis happens in local_ai/prompts.py via the LLM.
"""

from typing import Optional, Dict, Any


def detect_brand_lookalike(hostname: str) -> Optional[Dict[str, Any]]:
    """Stub — always returns None.

    Brand impersonation detection is performed dynamically by the LLM
    adjudicator (qwen3:4b-instruct via Ollama) using live RDAP/WHOIS
    organization identity and DuckDuckGo evidence gathered per URL.
    Zero hardcoded brand names or domain strings exist in this module.

    Args:
        hostname: Domain string (unused).

    Returns:
        Always None. Detection is handled by the AI pipeline.
    """
    return None


def levenshtein_distance(s1: str, s2: str) -> int:
    """Retained as a pure utility in case future dynamic brand matching needs it.
    Not wired to any hardcoded brand list."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]
