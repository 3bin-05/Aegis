import concurrent.futures
import logging
import threading
import uuid
from datetime import datetime, timezone
from collections import deque
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from ml_model import normalize_url, canonicalize_domain_target, MODEL_VERSION
from api.schemas.analysis import (
    AnalyzeRequest,
    AnalyzeResponse,
    BatchAnalyzeRequest,
    BatchAnalyzeResponse,
    ClassificationEnum,
    UserDecisionRequest,
    UserDecisionResponse,
    ScanHistoryItem,
    ScanHistoryResponse,
)
from api.dependencies import get_aegis_engine
from aegis_engine import AegisEngine, AnalysisResult
from aegis_engine.exceptions import EngineError

logger = logging.getLogger("aegis.api")

router = APIRouter(prefix="/api/v1", tags=["Analysis"])
legacy_router = APIRouter(prefix="/api", tags=["Analysis"], include_in_schema=False)

# In-memory storage for recent scans and user decisions (for UI history)
_MAX_HISTORY = 200
_history_items: deque = deque(maxlen=_MAX_HISTORY)
_scans_by_id: Dict[str, AnalyzeResponse] = {}
_history_lock = threading.Lock()


def _build_frontend_checks(result: AnalysisResult) -> Dict[str, Any]:
    """Transform backend internal signals into the structured checks format expected by UI."""
    signals = result.signals or {}
    cyber = signals.get("cyber_analysis", {})
    threat_intel = cyber.get("threat_intel", {}).get("data", {}) if isinstance(cyber.get("threat_intel"), dict) else {}

    # 1. ML Model Check
    ml_prob = float(signals.get("ml_probability", 0.0) or 0.0)
    ml_check = {
        "status": "completed",
        "prediction": str(signals.get("ml_label", result.classification)).lower(),
        "confidence": round(1.0 - ml_prob if ml_prob < 0.5 else ml_prob, 2),
        "phishing_probability": round(ml_prob, 4),
        "model_version": result.model_version,
        "features_used": 51,
    }

    # 2. Google Safe Browsing Check
    sb_data = threat_intel.get("safe_browsing", {}) if isinstance(threat_intel, dict) else {}
    sb_available = sb_data.get("available", False)
    sb_raw_status = str(sb_data.get("status", ""))
    if sb_available:
        sb_status = "completed"
    elif sb_raw_status.startswith("DEGRADED"):
        sb_status = sb_raw_status
    elif sb_raw_status == "missing_api_key" or not sb_data:
        sb_status = "unavailable"
    else:
        sb_status = "no_match"
    sb_check = {
        "status": sb_status,
        "threat_detected": sb_data.get("is_threat", False),
        "threat_type": ", ".join(sb_data.get("threat_types", [])) if sb_data.get("threat_types") else None,
        "match_count": len(sb_data.get("matches", []) or []),
        "details": sb_data,
    }

    # 3. VirusTotal Check
    vt_data = threat_intel.get("virustotal", {}) if isinstance(threat_intel, dict) else {}
    vt_raw_status = str(vt_data.get("status", ""))
    if vt_raw_status == "not_in_dataset":
        vt_status = "no_match"
    elif vt_data.get("available"):
        vt_status = "completed"
    elif vt_raw_status.startswith("DEGRADED"):
        vt_status = vt_raw_status
    elif vt_raw_status == "http_error_429":
        vt_status = "DEGRADED / RATE_LIMITED"
    elif vt_raw_status == "missing_api_key" or not vt_data:
        vt_status = "unavailable"
    else:
        vt_status = "no_match"
    vt_check = {
        "status": vt_status,
        "malicious": vt_data.get("malicious", 0),
        "suspicious": vt_data.get("suspicious", 0),
        "harmless": vt_data.get("harmless", 0),
        "undetected": vt_data.get("undetected", 0),
        "reason": vt_data.get("error"),
        "details": vt_data,
    }

    # 4. Live RDAP Domain Registration Check
    rdap_section = cyber.get("rdap", {}) if isinstance(cyber, dict) else {}
    rdap_data = rdap_section.get("data", {}) if isinstance(rdap_section, dict) else {}
    dns_section = cyber.get("dns", {}) if isinstance(cyber, dict) else {}
    dns_data = dns_section.get("data", {}) if isinstance(dns_section, dict) else {}

    rdap_raw_status = str(rdap_section.get("status", ""))
    if rdap_data.get("registered"):
        rdap_status = "completed"
    elif rdap_raw_status.startswith("DEGRADED"):
        rdap_status = rdap_raw_status
    elif not rdap_section.get("available"):
        rdap_status = "unavailable"
    else:
        rdap_status = "no_match"
    rdap_check = {
        "status": rdap_status,
        "domain": rdap_data.get("domain") or dns_data.get("hostname", ""),
        "registered": rdap_data.get("registered", dns_data.get("resolved", False)),
        "registrar": rdap_data.get("registrar"),
        "creation_date": rdap_data.get("registration_date"),
        "registration_date": rdap_data.get("registration_date"),
        "expiration_date": rdap_data.get("expiration_date"),
        "domain_age_days": rdap_data.get("domain_age_days"),
        "nameservers": rdap_data.get("nameservers") or dns_data.get("a_records", []),
        "status_codes": rdap_data.get("status_codes", []),
        "details": {
            **rdap_data,
            "nameservers": dns_data.get("a_records", []),
            "privacy_redacted": rdap_data.get("privacy_redacted", False),
        },
    }

    # 5. DomainShield Check (combines deterministic intel + dynamic LLM impersonation findings)
    ai_data = result.ai or {}
    lookalike_data = threat_intel.get("brand_lookalike") if isinstance(threat_intel, dict) else None
    has_static_lookalike = bool(lookalike_data and isinstance(lookalike_data, dict))
    has_ai_impersonation = bool(
        isinstance(ai_data, dict)
        and ai_data.get("impersonation_detected")
        and ai_data.get("impersonated_brand")
    )
    has_lookalike = has_static_lookalike or has_ai_impersonation
    if has_static_lookalike:
        matched_brand = lookalike_data.get("brand")
        official_dom = lookalike_data.get("official_domain")
        sim_score = lookalike_data.get("confidence")
        ds_details = lookalike_data
    elif has_ai_impersonation:
        matched_brand = ai_data.get("impersonated_brand")
        official_dom = ai_data.get("official_domain") or None
        sim_score = ai_data.get("confidence")
        technique = ai_data.get("impersonation_technique") or "typosquatting"
        ds_details = {
            "source": "ollama_dynamic_adjudicator",
            "matched_brand": matched_brand,
            "official_domain": official_dom,
            "techniques_triggered": [technique] if technique and technique != "none" else [],
            "confidence": sim_score,
        }
    else:
        matched_brand = None
        official_dom = None
        sim_score = None
        ds_details = {}

    domain_shield = {
        "status": "completed",
        "is_lookalike": has_lookalike,
        "impersonation_detected": has_lookalike,
        "matched_brand": matched_brand,
        "official_domain": official_dom,
        "official_target_domain": official_dom,
        "similarity_score": sim_score,
        "details": ds_details,
    }

    # 6. Local AI Check
    ai_avail = ai_data.get("available", False)
    ai_check = {
        "status": "completed" if ai_avail else ("unavailable" if not ai_data else str(ai_data.get("status", "unavailable"))),
        "provider": ai_data.get("provider", "ollama"),
        "model": ai_data.get("model", "qwen3:4b-instruct"),
        "explanation": ai_data.get("summary"),
        "latency_ms": ai_data.get("latency_ms"),
        "details": ai_data,
    }

    # 7. Web History & AEO Presence
    wh_section = cyber.get("web_history", {}) if isinstance(cyber, dict) else {}
    wh_data = wh_section.get("data", {}) if isinstance(wh_section, dict) else {}

    # 8. Redirects / Unwrapped Destination
    redir_section = cyber.get("redirects", {}) if isinstance(cyber, dict) else {}
    redir_data = dict(redir_section.get("data", {}) or {}) if isinstance(redir_section, dict) else {}
    if signals.get("resolved_destination") and not redir_data.get("final_url"):
        redir_data["final_url"] = signals["resolved_destination"]
    if signals.get("resolved_destination"):
        redir_data["resolved_destination"] = signals["resolved_destination"]

    return {
        "ml": ml_check,
        "google_safe_browsing": sb_check,
        "virustotal": vt_check,
        "rdap": rdap_check,
        "domain_shield": domain_shield,
        "ai": ai_check,
        "web_history": wh_data,
        "redirects": redir_data,
    }


def _build_ai_explanation(ai_data: Optional[Dict[str, Any]], classification: str) -> Optional[Dict[str, Any]]:
    """Build structured AIExplanation compatible with ThreatReport and VerdictCard."""
    if not ai_data or not ai_data.get("available"):
        return None

    raw_findings = ai_data.get("key_findings", [])
    reasons = [
        {
            "title": f"Key Finding {i + 1}",
            "explanation": str(f),
            "source": "local_ai",
            "severity": "high" if classification in ("MALICIOUS", "CRITICAL") else "medium",
        }
        for i, f in enumerate(raw_findings)
    ]

    return {
        "risk_level": (ai_data.get("final_verdict") or classification).lower(),
        "summary": ai_data.get("summary") or ai_data.get("risk_assessment") or "",
        "reasons": reasons,
        "anomalies": [
            {"title": "Signal", "explanation": s, "source": "signal_correlator"}
            for s in ai_data.get("supporting_signals", [])
        ],
        "similar_sites": [],
    }


def _build_domain_impersonation(result: AnalysisResult) -> Optional[Dict[str, Any]]:
    """Extract domain impersonation details from threat intel signals."""
    signals = result.signals or {}
    cyber = signals.get("cyber_analysis", {})
    threat_intel = cyber.get("threat_intel", {}).get("data", {}) if isinstance(cyber.get("threat_intel"), dict) else {}
    lookalike = threat_intel.get("brand_lookalike") if isinstance(threat_intel, dict) else None

    if lookalike and isinstance(lookalike, dict):
        return {
            "status": "completed",
            "is_lookalike": True,
            "impersonation_detected": True,
            "matched_brand": lookalike.get("brand"),
            "official_domain": lookalike.get("official_domain"),
            "official_target_domain": lookalike.get("official_domain"),
            "similarity_score": lookalike.get("confidence"),
            "details": lookalike,
        }
    ai_data = result.ai or {}
    if isinstance(ai_data, dict) and ai_data.get("impersonation_detected") and ai_data.get("impersonated_brand"):
        technique = ai_data.get("impersonation_technique") or "typosquatting"
        official_dom = ai_data.get("official_domain") or None
        return {
            "status": "completed",
            "is_lookalike": True,
            "impersonation_detected": True,
            "matched_brand": ai_data.get("impersonated_brand"),
            "official_domain": official_dom,
            "official_target_domain": official_dom,
            "similarity_score": ai_data.get("confidence"),
            "details": {
                "source": "ollama_dynamic_adjudicator",
                "techniques_triggered": [technique] if technique and technique != "none" else [],
            },
        }
    return None


def _build_analyze_response(
    result: AnalysisResult,
    requested_url: str,
    domain_key: Optional[str] = None,
    scanned_at: Optional[str] = None,
) -> AnalyzeResponse:
    """Build a standardized AnalyzeResponse from an AnalysisResult and record in history."""
    risk_score = result.risk_score if isinstance(result.risk_score, int) else 50
    risk_score = max(0, min(100, risk_score))

    raw_class = str(result.classification).upper()
    if raw_class in ("CRITICAL", "MALICIOUS"):
        classification_enum = ClassificationEnum.MALICIOUS
    elif raw_class == "SUSPICIOUS":
        classification_enum = ClassificationEnum.SUSPICIOUS
    else:
        classification_enum = ClassificationEnum.SAFE

    if classification_enum == ClassificationEnum.SAFE:
        action = "ALLOW"
    elif classification_enum == ClassificationEnum.SUSPICIOUS:
        action = "WARN"
    else:
        action = "BLOCK"

    scan_id = f"scan_{uuid.uuid4().hex[:12]}"
    now_iso = scanned_at or datetime.now(timezone.utc).isoformat()

    checks = _build_frontend_checks(result)
    ai_explanation = _build_ai_explanation(result.ai, classification_enum.value)
    domain_impersonation = _build_domain_impersonation(result)
    primary_reason = result.reasons[0] if result.reasons else f"Risk Score: {risk_score}/100"
    is_fallback = bool(result.signals.get("fallback_mode") or result.signals.get("ai_fallback", {}).get("active"))

    response = AnalyzeResponse(
        url=result.url,
        normalized_url=result.url,
        classification=classification_enum,
        risk_score=risk_score,
        reasons=result.reasons,
        signals=result.signals,
        ai=result.ai,
        model_version=result.model_version,
        cached=result.cached,
        analysis_time_ms=result.analysis_time_ms,
        scan_id=scan_id,
        action=action,
        status="completed",
        verdict=classification_enum.value,
        created_at=now_iso,
        scanned_at=now_iso,
        checks=checks,
        domain_impersonation=domain_impersonation,
        ai_explanation=ai_explanation,
        confidence_level="HIGH" if not is_fallback else "MEDIUM",
        reason=primary_reason,
        fallback_triggered=is_fallback,
        requested_url=requested_url,
        domain_key=domain_key,
    )

    history_entry = ScanHistoryItem(
        scan_id=scan_id,
        url=result.url,
        verdict=classification_enum.value,
        action=action,
        risk_score=risk_score,
        reasons=result.reasons or [],
        timestamp=now_iso,
    )
    with _history_lock:
        _history_items.appendleft(history_entry)
        _scans_by_id[scan_id] = response

    return response


def _run_analysis(
    payload: AnalyzeRequest,
    engine: AegisEngine,
    force_ai_analysis: Optional[bool] = None,
    requested_url_override: Optional[str] = None,
    domain_key: Optional[str] = None,
) -> AnalyzeResponse:
    """Shared analysis logic for /analyze, /analyze-url, and /analyze-batch endpoints."""
    logger.info(f"Received analysis request for URL length {len(payload.url)}")
    info = canonicalize_domain_target(payload.url)
    effective_domain_key = domain_key or info["cache_key"]
    result: AnalysisResult = engine.analyze(
        payload.url,
        force_ai_analysis=force_ai_analysis,
    )
    return _build_analyze_response(
        result,
        requested_url=requested_url_override or payload.url,
        domain_key=effective_domain_key,
    )


@router.post(
    "/analyze",
    response_model=AnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Primary URL security analysis endpoint",
    description="Analyzes a target URL for phishing threats using ML classification, cybersecurity analysis, and advisory local AI.",
)
@legacy_router.post(
    "/analyze",
    response_model=AnalyzeResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
def analyze_url(
    payload: AnalyzeRequest,
    engine: AegisEngine = Depends(get_aegis_engine),
) -> AnalyzeResponse:
    """Analyze input URL and return structured security classification and signals."""
    return _run_analysis(payload, engine)


@router.post(
    "/analyze-url",
    response_model=AnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Alias URL security analysis endpoint",
    description="Backward-compatible alias for POST /api/v1/analyze.",
    include_in_schema=True,
)
def analyze_url_alias(
    payload: AnalyzeRequest,
    engine: AegisEngine = Depends(get_aegis_engine),
) -> AnalyzeResponse:
    """Alias endpoint — delegates to the same analysis pipeline as /analyze."""
    return _run_analysis(payload, engine)


@router.post(
    "/analyze-batch",
    response_model=BatchAnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Batch URL security analysis endpoint",
    description="Analyzes multiple URLs in batch for search engine result annotations and real-time page scanning.",
)
@legacy_router.post(
    "/analyze-batch",
    response_model=BatchAnalyzeResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
@router.post(
    "/analyze/batch",
    response_model=BatchAnalyzeResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
def analyze_batch(
    payload: BatchAnalyzeRequest,
    engine: AegisEngine = Depends(get_aegis_engine),
) -> BatchAnalyzeResponse:
    """Analyze a batch of URLs concurrently with canonical domain deduplication & 30-day Firebase lookup."""
    ordered_entries: list[Dict[str, str]] = []
    seen_keys: set[str] = set()

    for raw_url in payload.urls:
        url_str = (raw_url or "").strip()
        if not url_str:
            continue
        try:
            canon = canonicalize_domain_target(url_str)
            cache_key = canon["cache_key"]
            analysis_url = canon["analysis_url"]
        except Exception:
            cache_key = url_str.lower()
            analysis_url = url_str
        if cache_key in seen_keys:
            continue
        seen_keys.add(cache_key)
        ordered_entries.append({
            "raw_url": url_str,
            "cache_key": cache_key,
            "analysis_url": analysis_url,
        })

    if not ordered_entries:
        return BatchAnalyzeResponse(results=[], total=0)

    force_ai: Optional[bool] = False if payload.skip_ai else None
    source_val = payload.source or "search_guard"
    results_by_key: Dict[str, AnalyzeResponse] = {}

    # 1. Batch lookup from centralized 30-day Firebase store first (single batchGet)
    if engine.firebase_store is not None:
        all_keys = [e["cache_key"] for e in ordered_entries]
        fb_hits = engine.firebase_store.get_domain_records_batch(
            all_keys, active_model_version=MODEL_VERSION
        )
        for entry in ordered_entries:
            hit = fb_hits.get(entry["cache_key"])
            if hit is not None:
                res_obj = AnalysisResult(
                    url=entry["analysis_url"],
                    classification=hit["classification"],
                    risk_score=int(hit["risk_score"]),
                    cached=True,
                    reasons=list(hit.get("reasons", [])),
                    signals=dict(hit.get("signals", {})),
                    model_version=hit.get("model_version", MODEL_VERSION),
                    analysis_time_ms=0.0,
                    ai=hit.get("ai"),
                )
                results_by_key[entry["cache_key"]] = _build_analyze_response(
                    res_obj,
                    requested_url=entry["raw_url"],
                    domain_key=entry["cache_key"],
                    scanned_at=hit.get("scanned_at"),
                )

    pending_entries = [e for e in ordered_entries if e["cache_key"] not in results_by_key]

    def _analyze_single(entry: Dict[str, str]) -> AnalyzeResponse:
        raw_url = entry["raw_url"]
        analysis_url = entry["analysis_url"]
        cache_key = entry["cache_key"]
        try:
            req = AnalyzeRequest(url=analysis_url, source=source_val)
            return _run_analysis(
                req,
                engine,
                force_ai_analysis=force_ai,
                requested_url_override=raw_url,
                domain_key=cache_key,
            )
        except Exception as err:
            logger.warning(f"Batch item analysis failed for {raw_url}: {err}")
            err_msg = str(err) or "Analysis failed"
            return AnalyzeResponse(
                url=analysis_url,
                requested_url=raw_url,
                domain_key=cache_key,
                normalized_url=analysis_url,
                classification=ClassificationEnum.SUSPICIOUS,
                risk_score=50,
                reasons=[f"Verification could not complete: {err_msg}"],
                signals={},
                ai=None,
                model_version="unavailable",
                cached=False,
                analysis_time_ms=0.0,
                action="WARN",
                status="failed",
                verdict="INSUFFICIENT_EVIDENCE",
                created_at=datetime.now(timezone.utc).isoformat(),
                confidence_level="LOW",
                reason=f"Verification could not complete: {err_msg}",
                fallback_triggered=True,
                error=err_msg,
            )

    if pending_entries:
        max_workers = min(5, len(pending_entries))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_key = {
                executor.submit(_analyze_single, entry): entry["cache_key"]
                for entry in pending_entries
            }
            for future in concurrent.futures.as_completed(future_to_key):
                k = future_to_key[future]
                entry = next(e for e in pending_entries if e["cache_key"] == k)
                try:
                    results_by_key[k] = future.result()
                except Exception as err:
                    logger.warning(f"Concurrent batch worker failed for {k}: {err}")
                    results_by_key[k] = AnalyzeResponse(
                        url=entry["analysis_url"],
                        requested_url=entry["raw_url"],
                        domain_key=k,
                        normalized_url=entry["analysis_url"],
                        classification=ClassificationEnum.SUSPICIOUS,
                        risk_score=50,
                        reasons=[f"Verification worker failed: {err}"],
                        signals={},
                        ai=None,
                        model_version="unavailable",
                        cached=False,
                        analysis_time_ms=0.0,
                        action="WARN",
                        status="failed",
                        verdict="INSUFFICIENT_EVIDENCE",
                        created_at=datetime.now(timezone.utc).isoformat(),
                        confidence_level="LOW",
                        reason=f"Verification worker failed: {err}",
                        fallback_triggered=True,
                        error=str(err),
                    )

    ordered_results = [
        results_by_key[e["cache_key"]]
        for e in ordered_entries
        if e["cache_key"] in results_by_key
    ]
    return BatchAnalyzeResponse(results=ordered_results, total=len(ordered_results))


@router.get(
    "/history",
    response_model=ScanHistoryResponse,
    summary="List recent URL scans history",
    description="Returns the list of recently performed scans for the dashboard history view.",
)
def get_scan_history() -> ScanHistoryResponse:
    """Return recent scan history items."""
    with _history_lock:
        scans = list(_history_items)
    return ScanHistoryResponse(scans=scans, total=len(scans))


@router.get(
    "/history/{scan_id}",
    response_model=AnalyzeResponse,
    summary="Get details for a specific scan ID",
    description="Retrieves the detailed scan response for a given scan_id from recent history.",
)
def get_scan_history_detail(scan_id: str) -> AnalyzeResponse:
    """Return specific scan details by ID."""
    with _history_lock:
        if scan_id in _scans_by_id:
            return _scans_by_id[scan_id]
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Scan ID '{scan_id}' not found.")


@router.get(
    "/status/{scan_id}",
    summary="Check scan completion status",
)
def get_scan_status(scan_id: str) -> dict:
    """Status probe for scans."""
    with _history_lock:
        if scan_id in _scans_by_id:
            return {"scan_id": scan_id, "status": "completed", "progress": 100}
    return {"scan_id": scan_id, "status": "not_found", "progress": 0}


@router.get(
    "/verdict/{scan_id}",
    response_model=AnalyzeResponse,
    summary="Retrieve verdict by scan ID",
)
def get_verdict(scan_id: str) -> AnalyzeResponse:
    """Return verdict details for a scan ID."""
    with _history_lock:
        if scan_id in _scans_by_id:
            return _scans_by_id[scan_id]
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Verdict for scan '{scan_id}' not found.")


@router.post(
    "/decisions",
    response_model=UserDecisionResponse,
    summary="Record user proceeding or canceling decision",
)
def record_user_decision(payload: UserDecisionRequest) -> UserDecisionResponse:
    """Record user override/decision from warning screen or extension."""
    logger.info(f"User decision recorded: scan={payload.scan_id}, decision={payload.decision}")
    now_iso = datetime.now(timezone.utc).isoformat()
    return UserDecisionResponse(
        status="recorded",
        scan_id=payload.scan_id,
        decision=payload.decision,
        created_at=now_iso,
    )
