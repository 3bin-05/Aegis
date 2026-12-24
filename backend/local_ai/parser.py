import re
import json
from typing import Dict, Any, List, Optional

from local_ai.models import AIAnalysisResult, AIStatus
from local_ai.config import AIConfig
from local_ai.exceptions import AIParserError

VALID_VERDICTS = {"SAFE", "SUSPICIOUS", "MALICIOUS", "CRITICAL"}


def extract_json_str(raw_text: str) -> str:
    """Extract valid JSON substring from raw model output text, stripping any thinking/reasoning tags."""
    if not raw_text or not isinstance(raw_text, str):
        raise AIParserError("Raw model text is empty or non-string")

    text = raw_text.strip()
    # Strip <think>...</think> blocks if produced by reasoning models
    text = re.sub(r"<think>[\s\S]*?</think>", "", text, flags=re.IGNORECASE).strip()

    # Match markdown code block ```json ... ```
    code_block_match = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", text, re.IGNORECASE)
    if code_block_match:
        return code_block_match.group(1).strip()

    # Match outermost JSON object braces
    brace_match = re.search(r"(\{[\s\S]*\})", text)
    if brace_match:
        return brace_match.group(1).strip()

    return text


def parse_ai_response(
    raw_text: str,
    provider_name: str,
    model_name: str,
    latency_ms: float,
    config: Optional[AIConfig] = None,
) -> AIAnalysisResult:
    """Parse, validate, and sanitize raw LLM completion output into typed AIAnalysisResult.

    Strictly produces one of three final verdicts: SAFE, SUSPICIOUS, MALICIOUS.
    """
    cfg = config or AIConfig()

    try:
        json_str = extract_json_str(raw_text)
        data = json.loads(json_str)

        if not isinstance(data, dict):
            raise AIParserError(f"Expected JSON object, got {type(data).__name__}")

        def sanitize_str(val: Any, max_len: int) -> str:
            if not val:
                return ""
            s = str(val).strip()
            return s[:max_len]

        def sanitize_list(val: Any, max_items: int, max_len: int) -> List[str]:
            if not isinstance(val, list):
                return []
            res: List[str] = []
            for item in val[:max_items]:
                if item:
                    res.append(str(item).strip()[:max_len])
            return res

        # --- Extract adjudicator JSON fields: verdict, confidence, verified_entity, reason ---
        raw_verdict = data.get("verdict") or data.get("final_verdict")
        verdict: Optional[str] = None
        final_verdict: Optional[str] = None
        if isinstance(raw_verdict, str):
            clean_verdict = raw_verdict.strip().upper()
            if clean_verdict in VALID_VERDICTS:
                final_verdict = "MALICIOUS" if clean_verdict == "CRITICAL" else clean_verdict
                verdict = final_verdict.lower()

        raw_confidence = data.get("confidence")
        confidence: Optional[float] = None
        if isinstance(raw_confidence, (int, float)) and not isinstance(raw_confidence, bool):
            confidence = max(0.0, min(1.0, float(raw_confidence)))

        verified_entity = sanitize_str(data.get("verified_entity"), cfg.max_text_length) or "Unknown"
        reason = sanitize_str(data.get("reason"), cfg.max_text_length)

        impersonation_detected = bool(data.get("impersonation_detected", False))
        impersonated_brand = sanitize_str(data.get("impersonated_brand"), 120)
        if impersonated_brand.lower() in ("", "none", "null", "n/a", "unknown"):
            impersonated_brand = ""
        official_domain = sanitize_str(data.get("official_domain"), 200).lower()
        if official_domain in ("none", "null", "n/a", "unknown"):
            official_domain = ""
        impersonation_technique = sanitize_str(data.get("impersonation_technique"), 60).lower() or "none"

        if impersonation_detected and impersonated_brand and final_verdict == "SAFE":
            final_verdict = "SUSPICIOUS"
            verdict = "suspicious"

        summary = sanitize_str(data.get("summary"), cfg.max_text_length) or reason
        risk_assessment = sanitize_str(data.get("risk_assessment"), cfg.max_text_length) or reason

        key_findings = sanitize_list(data.get("key_findings"), cfg.max_findings, cfg.max_text_length)
        if not key_findings and (reason or verified_entity != "Unknown"):
            synthesized: List[str] = []
            if verified_entity and verified_entity != "Unknown":
                synthesized.append(f"Verified Organization: {verified_entity}")
            if reason:
                synthesized.append(reason)
            key_findings = synthesized[: cfg.max_findings]

        supporting_signals = sanitize_list(data.get("supporting_signals"), cfg.max_findings, cfg.max_text_length)
        conflicting_signals = sanitize_list(data.get("conflicting_signals"), cfg.max_findings, cfg.max_text_length)
        uncertainties = sanitize_list(data.get("uncertainties"), cfg.max_findings, cfg.max_text_length)

        raw_score = data.get("final_score")
        final_score: Optional[int] = None
        if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
            final_score = max(0, min(100, int(round(raw_score))))
        elif final_verdict is not None:
            conf = confidence if confidence is not None else 0.8
            if final_verdict == "SAFE":
                final_score = max(0, min(29, int(round((1.0 - conf) * 29))))
            elif final_verdict == "SUSPICIOUS":
                final_score = max(30, min(69, int(round(30 + conf * 39))))
            else:
                final_score = max(70, min(100, int(round(70 + conf * 30))))

        # Consistency check: clamp score to match 3 strict ranges
        if final_verdict and final_score is not None:
            if final_verdict == "SAFE" and final_score > 29:
                final_score = min(29, final_score)
            elif final_verdict == "SUSPICIOUS" and not (30 <= final_score <= 69):
                final_score = max(30, min(69, final_score))
            elif final_verdict == "MALICIOUS" and final_score < 70:
                final_score = max(70, final_score)

        return AIAnalysisResult(
            available=True,
            status=AIStatus.SUCCESS,
            provider=provider_name,
            model=model_name,
            verdict=verdict,
            confidence=confidence,
            verified_entity=verified_entity,
            reason=reason,
            summary=summary,
            risk_assessment=risk_assessment,
            key_findings=key_findings,
            supporting_signals=supporting_signals,
            conflicting_signals=conflicting_signals,
            uncertainties=uncertainties,
            final_verdict=final_verdict,
            final_score=final_score,
            impersonation_detected=bool(impersonation_detected and impersonated_brand),
            impersonated_brand=impersonated_brand or None,
            official_domain=official_domain or None,
            impersonation_technique=impersonation_technique if impersonation_detected else "none",
            latency_ms=round(latency_ms, 2),
            error=None,
        )

    except Exception as e:
        return AIAnalysisResult(
            available=False,
            status=AIStatus.INVALID_RESPONSE,
            provider=provider_name,
            model=model_name,
            latency_ms=round(latency_ms, 2),
            error=f"Failed to parse AI response JSON: {str(e)}",
        )
