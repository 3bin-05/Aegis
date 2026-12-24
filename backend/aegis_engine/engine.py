import os
import re
import time
import logging
from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass, asdict

from ml_model import (
    predict_url,
    normalize_url,
    canonicalize_domain_target,
    decompose_domain,
    FeedbackLogger,
    MODEL_VERSION,
)
from ml_model.exceptions import InvalidURLError
from cache import MemoryCache
from firebase import FirebaseDomainStore, get_firebase_domain_store
from cyber_analysis import CyberOrchestrator, CyberAnalysisResult
from local_ai import LocalAIAnalyzer, AIAnalysisResult
from .risk_scorer import calculate_risk_score
from .decision_engine import DecisionConfig, classify_risk, generate_reasons
from .exceptions import EngineError

logger = logging.getLogger("aegis.engine")


@dataclass
class AnalysisResult:
    """Standard contract for Aegis Engine analysis output."""
    url: str
    classification: str
    risk_score: int
    cached: bool
    reasons: List[str]
    signals: Dict[str, Any]
    model_version: str
    analysis_time_ms: float
    ai: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert result object to dictionary."""
        return asdict(self)


class AegisEngine:
    """Central orchestration engine for AEGIS phishing prevention analysis."""

    def __init__(
        self,
        cache: Optional[MemoryCache] = None,
        decision_config: Optional[DecisionConfig] = None,
        predictor_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
        cyber_orchestrator: Optional[CyberOrchestrator] = None,
        enable_cyber_analysis: Optional[bool] = None,
        ai_analyzer: Optional[LocalAIAnalyzer] = None,
        enable_ai: Optional[bool] = None,
        firebase_store: Optional[FirebaseDomainStore] = None,
        feedback_logger: Optional[FeedbackLogger] = None,
    ):
        self.cache = cache if cache is not None else MemoryCache()
        # Use centralized 30-day Firebase store by default unless a custom isolated test cache was injected
        self.firebase_store: Optional[FirebaseDomainStore] = (
            firebase_store
            if firebase_store is not None
            else (get_firebase_domain_store() if cache is None else None)
        )
        self.decision_config = decision_config or DecisionConfig()
        self.predictor_fn = predictor_fn or predict_url
        self._custom_cyber_orchestrator = cyber_orchestrator is not None
        self.cyber_orchestrator = cyber_orchestrator or CyberOrchestrator()

        if enable_cyber_analysis is not None:
            self.enable_cyber_analysis = enable_cyber_analysis
        elif cyber_orchestrator is not None:
            self.enable_cyber_analysis = True
        else:
            self.enable_cyber_analysis = (
                os.getenv("AEGIS_CYBER_ANALYSIS_ENABLED", "false").lower() == "true"
            )

        self._custom_ai_analyzer = ai_analyzer is not None
        self.ai_analyzer = ai_analyzer or LocalAIAnalyzer()
        if enable_ai is not None:
            self.enable_ai = enable_ai
        elif ai_analyzer is not None:
            self.enable_ai = True
        else:
            self.enable_ai = (
                os.getenv("AEGIS_AI_ENABLED", "false").lower() == "true"
            )

        fs_client = getattr(self.firebase_store, "_db", None) if self.firebase_store else None
        self.feedback_logger = feedback_logger or FeedbackLogger(firestore_client=fs_client)

    def analyze(
        self,
        url: str,
        force_cyber_analysis: Optional[bool] = None,
        force_ai_analysis: Optional[bool] = None,
    ) -> AnalysisResult:
        """Run complete Aegis security analysis on the provided URL with multi-tiered fallback.

        Args:
            url: The input URL string.
            force_cyber_analysis: Override whether deep cybersecurity analysis is executed.
            force_ai_analysis: Override whether Local AI context analysis is executed.

        Returns:
            AnalysisResult with classification, risk_score, reasons, signals, ai, etc.

        Raises:
            InvalidURLError: If the input URL is empty, None, or non-string.
        """
        if url is None or not isinstance(url, str):
            raise InvalidURLError(
                f"URL must be a non-empty string, got {type(url).__name__}"
            )

        if not url.strip():
            raise InvalidURLError("URL string cannot be empty or whitespace-only")

        canonical_info = canonicalize_domain_target(url)
        canonical_url = canonical_info["analysis_url"]
        cache_key = canonical_info["cache_key"]
        start_time = time.perf_counter()

        try:
            return self._execute_pipeline(
                url,
                canonical_url,
                cache_key,
                start_time,
                force_cyber_analysis,
                force_ai_analysis,
                is_path_preserved=bool(canonical_info.get("is_path_preserved")),
            )
        except InvalidURLError:
            raise
        except Exception as err:
            logger.error(
                f"Aegis primary pipeline encountered error: {err}. Activating Emergency ML Fallback.",
                exc_info=True,
            )
            return self._emergency_fallback(url, canonical_url, str(err), start_time)

    def _execute_pipeline(
        self,
        url: str,
        canonical_url: str,
        cache_key: str,
        start_time: float,
        force_cyber_analysis: Optional[bool] = None,
        force_ai_analysis: Optional[bool] = None,
        is_path_preserved: bool = False,
    ) -> AnalysisResult:
        active_version = MODEL_VERSION

        # 1a. Centralized 30-day Firebase Domain Store lookup
        if self.firebase_store is not None:
            fb_record = self.firebase_store.get_domain_record(
                cache_key, active_model_version=active_version
            )
            if fb_record is not None:
                elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
                return AnalysisResult(
                    url=canonical_url,
                    classification=fb_record["classification"],
                    risk_score=int(fb_record["risk_score"]),
                    cached=True,
                    reasons=list(fb_record.get("reasons", [])),
                    signals=dict(fb_record.get("signals", {})),
                    model_version=fb_record.get("model_version", active_version),
                    analysis_time_ms=elapsed_ms,
                    ai=fb_record.get("ai"),
                )

        # 1b. In-process Trust Cache lookup (Tier 1 Fallback / Fast-path)
        cached_data = self.cache.get(
            cache_key, active_model_version=active_version
        )
        if cached_data is not None:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return AnalysisResult(
                url=canonical_url,
                classification=cached_data["classification"],
                risk_score=cached_data["risk_score"],
                cached=True,
                reasons=list(cached_data.get("reasons", [])),
                signals=dict(cached_data.get("signals", {})),
                model_version=cached_data.get("model_version", active_version),
                analysis_time_ms=elapsed_ms,
                ai=cached_data.get("ai"),
            )

        # 2. Local ML Primary Classifier (NO static allowlist/whitelist fast-path bypasses)
        ml_result = self.predictor_fn(canonical_url)
        if not isinstance(ml_result, dict):
            raise EngineError(
                f"Predictor returned invalid result type: {type(ml_result).__name__}"
            )

        if "probability" not in ml_result:
            # Propagate schema error cleanly during scoring below
            ml_prob = 0.5
        else:
            ml_prob = float(ml_result.get("probability", 0.0) or 0.0)
        ml_pred = int(ml_result.get("prediction", 0) or 0)
        safe_certainty_max = float(os.getenv("AEGIS_ML_HIGH_CERTAINTY_SAFE_MAX", "0.15"))
        decomp_info = ml_result.get("domain_decomposition") or {}
        host_for_ip_check = decomp_info.get("full_hostname") or (
            canonical_url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        )
        is_direct_ip = bool(host_for_ip_check and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host_for_ip_check))
        ml_needs_verification = (ml_pred == 1) or (ml_prob >= safe_certainty_max) or is_direct_ip

        # 3. Always run Live Telemetry Enrichment (RDAP, Safe Browsing, VirusTotal, WebHistory, DNS/TLS/Redirects)
        # on every uncached scan unless explicitly disabled (e.g., force_cyber_analysis=False or unit-test isolation)
        should_run_cyber = (
            force_cyber_analysis
            if force_cyber_analysis is not None
            else self.enable_cyber_analysis
        )

        cyber_result: Optional[CyberAnalysisResult] = None
        cyber_signals: List[Any] = []

        if should_run_cyber:
            try:
                # Pass original full URL when path-preserved (e.g. URL shorteners) so redirects resolve cleanly
                cyber_target = url if is_path_preserved else canonical_url
                cyber_result = self.cyber_orchestrator.analyze(cyber_target)
                if cyber_result and cyber_result.signals:
                    cyber_signals = cyber_result.signals
            except Exception as cyber_err:
                logger.warning(
                    f"Cyber analysis encountered an error for {canonical_url}: {cyber_err}. "
                    f"Falling back to local ML heuristics."
                )
                cyber_signals = []

        # 3b. Re-evaluate ML on resolved cross-domain destination (e.g., shortener -> final URL)
        scoring_ml_result = ml_result
        resolved_destination: Optional[str] = None
        dest_decomposition: Optional[Dict[str, Any]] = None
        redirects_data = (
            cyber_result.redirects.data
            if cyber_result and getattr(cyber_result, "redirects", None) and isinstance(cyber_result.redirects.data, dict)
            else {}
        )
        candidate_final_url = redirects_data.get("evaluated_destination") or redirects_data.get("final_url")
        has_redirect_danger = any(
            getattr(s, "type", None) in ("ssrf_redirect_blocked", "redirect_loop_detected", "https_to_http_downgrade")
            for s in cyber_signals
        )

        if (
            candidate_final_url
            and isinstance(candidate_final_url, str)
            and candidate_final_url != canonical_url
            and not has_redirect_danger
        ):
            orig_reg = decompose_domain(canonical_url).get("registered_domain", "")
            dest_reg = decompose_domain(candidate_final_url).get("registered_domain", "")
            if dest_reg and dest_reg != orig_reg:
                resolved_destination = candidate_final_url
                dest_decomposition = decompose_domain(candidate_final_url)
                dest_canonical = canonicalize_domain_target(candidate_final_url)["analysis_url"]
                try:
                    dest_ml = self.predictor_fn(dest_canonical)
                    if isinstance(dest_ml, dict) and "probability" in dest_ml:
                        scoring_ml_result = dest_ml
                except Exception as dest_ml_err:
                    logger.debug(f"Destination ML evaluation failed for {dest_canonical}: {dest_ml_err}")

        # 4. Integrated Risk Scoring (DETERMINISTIC)
        risk_res = calculate_risk_score(scoring_ml_result, security_signals=cyber_signals)

        # 5. Decision Classification (DETERMINISTIC)
        classification = classify_risk(risk_res.score, self.decision_config)

        # 6. Reason Generation
        reasons = generate_reasons(
            classification, risk_res.score, scoring_ml_result, security_signals=cyber_signals
        )
        if resolved_destination:
            dest_host = dest_decomposition.get("full_hostname") if dest_decomposition else resolved_destination
            reasons.insert(
                0,
                f"Redirect destination unwrapped safely to '{dest_host}' ({resolved_destination}).",
            )

        # 7. Aggregated Signals
        signals: Dict[str, Any] = {
            "ml_probability": scoring_ml_result.get("probability"),
            "ml_prediction": scoring_ml_result.get("prediction"),
            "ml_label": scoring_ml_result.get("label"),
            "wrapper_ml_probability": ml_result.get("probability") if resolved_destination else None,
            "resolved_destination": resolved_destination,
            "destination_domain_decomposition": dest_decomposition,
            "domain_decomposition": scoring_ml_result.get("domain_decomposition") or dest_decomposition or ml_result.get("domain_decomposition"),
            "triggered_features": scoring_ml_result.get("triggered_features") or ml_result.get("triggered_features"),
            "enrichment_triggered": bool(should_run_cyber),
        }

        if cyber_result is not None:
            signals["cyber_analysis"] = cyber_result.to_dict()
            degraded: Dict[str, str] = {}
            for sec_name in ("dns", "http", "tls", "redirects", "rdap", "web_history"):
                sec_obj = getattr(cyber_result, sec_name, None)
                sec_status = str(getattr(sec_obj, "status", "") or "")
                if sec_status.startswith("DEGRADED") or sec_status in ("timeout", "error"):
                    degraded[sec_name] = sec_status
            ti_data = getattr(getattr(cyber_result, "threat_intel", None), "data", None) or {}
            if isinstance(ti_data, dict):
                for ti_key in ("virustotal", "safe_browsing"):
                    ti_entry = ti_data.get(ti_key)
                    if isinstance(ti_entry, dict):
                        ti_status = str(ti_entry.get("status", "") or "")
                        if ti_status.startswith("DEGRADED"):
                            degraded[ti_key] = ti_status
            if degraded:
                signals["degraded_engines"] = degraded

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        model_version = ml_result.get("model_version", active_version)

        result = AnalysisResult(
            url=canonical_url,
            classification=classification,
            risk_score=risk_res.score,
            cached=False,
            reasons=reasons,
            signals=signals,
            model_version=model_version,
            analysis_time_ms=elapsed_ms,
            ai=None,
        )

        # 8. Evidence-Grounded Local LLM Adjudication (Tier 4)
        # Always executed on every uncached scan when AI is enabled unless explicitly skipped
        should_run_ai = (
            force_ai_analysis
            if force_ai_analysis is not None
            else self.enable_ai
        )

        has_authoritative_threat = any(
            getattr(s, "type", None) in ("known_malicious_match", "virustotal_malicious", "google_safebrowsing_threat")
            for s in cyber_signals
        )

        if should_run_ai:
            try:
                ai_res = self.ai_analyzer.analyze(result)
                if ai_res:
                    result.ai = ai_res.to_dict()

                    # Apply LLM's authoritative verdict when available and valid
                    if ai_res.available and ai_res.final_verdict and ai_res.final_score is not None:
                        prev_classification = result.classification
                        prev_score = result.risk_score

                        verdict = ai_res.final_verdict.upper()
                        if verdict == "CRITICAL":
                            verdict = "MALICIOUS"

                        # Never allow LLM to downgrade an authoritative threat-intel match to SAFE
                        if has_authoritative_threat and verdict == "SAFE":
                            verdict = prev_classification
                            final_score_val = prev_score
                        else:
                            final_score_val = ai_res.final_score

                        result.classification = verdict
                        result.risk_score = final_score_val

                        concise_reason = (ai_res.reason or ai_res.summary or "").strip()
                        if verdict != prev_classification:
                            msg = (
                                f"AI Threat Analyst verified '{ai_res.verified_entity}' and overrode "
                                f"{prev_classification}→{verdict} (score: {prev_score}→{final_score_val}). "
                                f"{concise_reason}".strip()
                            )
                            result.reasons.insert(0, msg)
                        elif concise_reason:
                            result.reasons.insert(0, concise_reason)
                        else:
                            result.reasons.insert(
                                0,
                                f"AI Threat Analyst confirmed {ai_res.final_verdict} verdict "
                                f"(final score: {ai_res.final_score}/100)."
                            )

                        result.signals["deterministic_pre_ai"] = {
                            "classification": prev_classification,
                            "risk_score": prev_score,
                        }

                        # 8b. Continuous Learning Feedback Logger (confidence >= 0.85 overrides)
                        # Log against unwrapped destination URL if this was a shortener redirect
                        feedback_target_url = resolved_destination or canonical_url
                        feedback_ml_prob = float(scoring_ml_result.get("probability", ml_prob) or ml_prob)
                        feedback_ml_pred = int(scoring_ml_result.get("prediction", ml_pred) or ml_pred)
                        try:
                            rdap_data = (
                                result.signals.get("cyber_analysis", {})
                                .get("rdap", {})
                                .get("data", {})
                            )
                            domain_age_days = rdap_data.get("domain_age_days")
                            logged = self.feedback_logger.log_override(
                                url=feedback_target_url,
                                ml_probability=feedback_ml_prob,
                                ml_prediction=feedback_ml_pred,
                                llm_verdict=ai_res.verdict or ai_res.final_verdict,
                                llm_confidence=ai_res.confidence,
                                verified_entity=ai_res.verified_entity,
                                domain_age_days=domain_age_days,
                            )
                            if logged is not None:
                                result.signals["feedback_logged"] = True
                        except Exception as fb_err:
                            logger.warning(f"Continuous feedback logging failed for {canonical_url}: {fb_err}")
                    else:
                        # AI unavailable or timed out: record graceful fallback
                        result.signals["ai_fallback"] = {
                            "active": True,
                            "reason": ai_res.error or f"AI status: {ai_res.status}",
                            "reverted_to": "deterministic",
                        }
            except Exception as e:
                logger.warning(f"Local AI failed for {canonical_url}: {e}. Falling back to deterministic.")
                result.ai = {
                    "available": False,
                    "status": "provider_error",
                    "error": str(e),
                }
                result.signals["ai_fallback"] = {
                    "active": True,
                    "reason": str(e),
                    "reverted_to": "deterministic",
                }

        # 9. Trust Cache & Firebase 30-day Storage
        # Never persist degraded or AI-offline fallback verdicts into the 30-day Firestore cache
        ai_failed = bool(
            should_run_ai and (not result.ai or not result.ai.get("available"))
        )
        is_degraded_or_fallback = bool(
            result.signals.get("degraded_engines") or ai_failed
        )
        if not ai_failed:
            self.cache.set(
                cache_key, result.to_dict(), model_version=model_version
            )
        if not is_degraded_or_fallback and self.firebase_store is not None:
            self.firebase_store.upsert_domain_record(cache_key, result.to_dict())

        return result

    def _emergency_fallback(
        self,
        url: str,
        canonical_url: str,
        error_msg: str,
        start_time: float,
    ) -> AnalysisResult:
        """Emergency Tier 1/2 Fallback: If deep analysis or pipeline crashes,
        safely fall back to the standalone local ML model and safe heuristics without failing open."""
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        try:
            ml_res = self.predictor_fn(url)
            prob = float(ml_res.get("probability", 0.5))
            score = int(prob * 100)

            if score >= self.decision_config.critical_threshold:
                classification = "MALICIOUS"
            elif score >= self.decision_config.safe_threshold:
                classification = "SUSPICIOUS"
            else:
                classification = "SAFE"

            reasons = [
                f"Emergency Fallback Mode active: primary pipeline encountered an issue ({error_msg}).",
                f"Classified via local XGBoost ML model with {round(prob * 100, 1)}% phishing probability."
            ]
            signals = {
                "fallback_mode": True,
                "fallback_reason": error_msg,
                "ml_probability": prob,
                "ml_label": ml_res.get("label", classification),
            }
        except Exception as ml_err:
            classification = "SUSPICIOUS"
            score = 50
            reasons = [
                f"Emergency Fallback Mode: Engine and ML failure ({error_msg}; {ml_err}).",
                "Flagged as SUSPICIOUS to protect the user."
            ]
            signals = {
                "fallback_mode": True,
                "fallback_reason": f"{error_msg} | {ml_err}",
                "ml_probability": 0.5,
                "ml_label": "UNKNOWN",
            }

        return AnalysisResult(
            url=canonical_url,
            classification=classification,
            risk_score=score,
            cached=False,
            reasons=reasons,
            signals=signals,
            model_version=MODEL_VERSION,
            analysis_time_ms=elapsed_ms,
            ai={
                "available": False,
                "status": "fallback_bypassed",
                "error": error_msg,
            },
        )
