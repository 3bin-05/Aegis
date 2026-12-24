import json
from typing import Dict, Any, List

from local_ai.models import AIContext
from ml_model.feature_extractor import (
    canonicalize_domain_target,
    decompose_domain,
    extract_features,
    summarize_triggered_lexical_features,
)

SYSTEM_PROMPT = """You are a Senior Threat Intelligence Analyst adjudicating URL risk using strictly evidence-based reasoning. Each scan is completely stateless. You will receive:
1. Full URL, Hostname, Subdomain, and Registrable Root Domain (eTLD+1)
2. Initial ML Classifier Score & Lexical Features
3. WHOIS/RDAP Registration Data (Domain Age, Registrar, Registrant Org)
4. Live Threat Intelligence & Web Search Snippets (Google Safe Browsing, VirusTotal, DomainShield, RDAP, DuckDuckGo)

Follow these deterministic adjudication rules in strict priority order:
- **1. Brand Spoofing / Typosquatting & Homoglyph Check (HIGHEST PRIORITY):** Compare `registered_domain` and `full_hostname` against globally recognized brands and services for character omissions (e.g., `faceook.com` missing `'b'` vs `facebook.com`), adjacent-key typos, character substitutions (`0`/`o`, `1`/`l`/`i`, `rn`/`m`), combo-squatting (`<brand>-login.<tld>`), subdomain spoofing (`<brand>.<unrelated-domain>.<tld>`), or IDN homoglyphs (`xn--`). NEVER assume or invent a `verified_entity` (such as 'Meta Platforms, Inc.') unless that organization name appears verbatim in `3_whois_rdap_registration_data.registrant_org` or verified official snippets. If `registered_domain` resembles a major brand by typo/lookalike and `registrant_org` is null/redacted or unrelated (especially if TLS verification failed), you MUST set `"impersonation_detected": true`, `"impersonated_brand"`, `"official_domain"`, and classify as `malicious` or `suspicious` EVEN IF VirusTotal, Safe Browsing, and ML are clean or the domain is aged.
- **2. Root-Domain Authority Check:** In `subdomain.rootdomain.tld`, the owning entity of `rootdomain.tld` owns and operates all subdomains under it (e.g., `docs.google.com` and `drive.google.com` are official subdomains of `google.com`). Always distinguish an official subdomain of the exact real `registered_domain` (`google.com`) from a lookalike/typosquatting root domain (`faceook.com`).
- **3. Evidence-First Classification Rule (For Genuine Official Platforms):** Only when NO brand impersonation/typosquatting and NO TLS verification failure exist: do NOT classify an established multi-year platform subdomain (such as `docs.google.com`, `drive.google.com`, `github.com`) as `suspicious` or `malicious` based solely on theoretical misuse ("forms can be used for phishing"), generic web-search articles about platform abuse, high ML probability, or long/opaque form path IDs (`/forms/d/e/...`). When Google Safe Browsing, VirusTotal, RDAP (established root domain), and TLS are clean with no typosquatting, classify as `safe`.
- **4. URL Shortener & Redirect Chain Verification:** When `redirect_signals.final_url` shows a shortener resolved to a final destination, evaluate the final resolved destination (`final_url` and its `registered_domain`).
- **5. Zero Speculation:** Cite only concrete telemetry (domain age, `registrant_org`, Safe Browsing/VirusTotal counts, TLS status, or typosquatting comparison).

Respond strictly with valid JSON matching the schema:
{
  "verdict": "safe" | "suspicious" | "malicious",
  "confidence": 0.0 to 1.0,
  "verified_entity": "Name of owning organization or Unknown",
  "reason": "1-2 concise sentences citing root domain ownership, domain age, brand impersonation if any, and security telemetry.",
  "impersonation_detected": true | false,
  "impersonated_brand": "Brand name if impersonation_detected is true, else None",
  "official_domain": "Official domain (e.g. facebook.com) if impersonation_detected is true, else empty string",
  "impersonation_technique": "none" | "typosquatting" | "homoglyph" | "subdomain_spoofing" | "combo_squatting"
}"""


def build_ai_context(analysis_result: Any) -> AIContext:
    """Extract a safe, controlled AIContext dictionary from an AnalysisResult instance."""
    url = getattr(analysis_result, "url", "")
    risk_score = getattr(analysis_result, "risk_score", 0)
    classification = getattr(analysis_result, "classification", "SAFE")
    if classification == "CRITICAL":
        classification = "MALICIOUS"
    reasons = getattr(analysis_result, "reasons", [])
    raw_signals = getattr(analysis_result, "signals", {}) or {}

    try:
        canonical_info = canonicalize_domain_target(url)
        ml_input_url = canonical_info.get("analysis_url", url)
    except Exception:
        ml_input_url = url

    decomp = decompose_domain(ml_input_url)
    domain_decomposition = {
        "full_url": ml_input_url,
        "hostname": decomp.get("full_hostname", ""),
        "subdomain": decomp.get("subdomain", ""),
        "registered_domain": decomp.get("registered_domain", ""),
        "suffix": decomp.get("suffix", ""),
        "subdomain_depth": decomp.get("subdomain_depth", 0),
    }

    ml_signal = {
        "probability": raw_signals.get("ml_probability"),
        "prediction": raw_signals.get("ml_prediction"),
        "label": raw_signals.get("ml_label"),
        "preliminary_risk_score": risk_score,
        "preliminary_classification": classification,
    }

    # Summarize lexical features strictly on normalized/canonicalized target
    # so long random form/document path IDs are not misreported as lexical URL anomalies
    triggered_features = raw_signals.get("triggered_features")
    if not isinstance(triggered_features, dict):
        try:
            triggered_features = summarize_triggered_lexical_features(extract_features(ml_input_url))
        except Exception:
            triggered_features = {}

    cyber = raw_signals.get("cyber_analysis", {}) or {}

    dns_signals = {
        "resolved": cyber.get("dns", {}).get("data", {}).get("resolved"),
        "a_records": cyber.get("dns", {}).get("data", {}).get("a_records", []),
        "is_direct_ip": cyber.get("dns", {}).get("data", {}).get("is_direct_ip"),
    }

    http_signals = {
        "status_code": cyber.get("http", {}).get("data", {}).get("status_code"),
        "content_type": cyber.get("http", {}).get("data", {}).get("content_type"),
        "scheme": cyber.get("http", {}).get("data", {}).get("scheme"),
    }

    tls_signals = {
        "available": cyber.get("tls", {}).get("available"),
        "tls_version": cyber.get("tls", {}).get("data", {}).get("tls_version"),
        "hostname_verified": cyber.get("tls", {}).get("data", {}).get("hostname_verified"),
        "days_until_expiry": cyber.get("tls", {}).get("data", {}).get("certificate", {}).get("days_until_expiry"),
    }

    redirect_raw = cyber.get("redirects", {}).get("data", {}) or {}
    resolved_dest = (
        raw_signals.get("resolved_destination")
        or redirect_raw.get("evaluated_destination")
        or redirect_raw.get("final_url")
    )
    redirect_signals = {
        "original_url": redirect_raw.get("original_url") or url,
        "final_url": resolved_dest,
        "redirect_chain": redirect_raw.get("redirect_chain", []),
        "redirect_count": redirect_raw.get("redirect_count", 0),
        "hostname_changes": redirect_raw.get("hostname_changes", 0),
        "scheme_changes": redirect_raw.get("scheme_changes", 0),
        "destination_domain_decomposition": (
            raw_signals.get("destination_domain_decomposition")
            or (decompose_domain(resolved_dest) if resolved_dest else None)
        ),
    }

    threat_intel_data = cyber.get("threat_intel", {}).get("data", {}) or {}
    threat_intel_signals = {
        "matched": threat_intel_data.get("matched", False),
        "is_blocked": threat_intel_data.get("is_blocked", False),
        "is_official_domain": threat_intel_data.get("is_official_domain", False),
        "official_info": threat_intel_data.get("official_info"),
        "brand_lookalike_detected": bool(threat_intel_data.get("brand_lookalike")),
        "virustotal": threat_intel_data.get("virustotal", {}),
        "safe_browsing": threat_intel_data.get("safe_browsing", {}),
    }

    rdap_raw = cyber.get("rdap", {}).get("data", {}) or {}
    rdap_signals = {
        "registered_domain": rdap_raw.get("registered_domain") or domain_decomposition["registered_domain"],
        "domain_age_days": rdap_raw.get("domain_age_days"),
        "is_established_domain": rdap_raw.get("is_established_domain"),
        "registration_date": rdap_raw.get("registration_date"),
        "registrar": rdap_raw.get("registrar"),
        "registrant_org": rdap_raw.get("registrant_org"),
        "privacy_redacted": rdap_raw.get("privacy_redacted"),
        "whois_fallback_used": rdap_raw.get("whois_fallback_used"),
    }

    web_history_signals = cyber.get("web_history", {}).get("data", {}) or {}

    return AIContext(
        url=url,
        domain_decomposition=domain_decomposition,
        ml_signal=ml_signal,
        triggered_features=triggered_features,
        risk_score=risk_score,
        classification=classification,
        dns_signals=dns_signals,
        http_signals=http_signals,
        tls_signals=tls_signals,
        redirect_signals=redirect_signals,
        threat_intel_signals=threat_intel_signals,
        rdap_signals=rdap_signals,
        web_history_signals=web_history_signals,
        reasons=list(reasons),
    )


def build_prompt_messages(context: AIContext) -> List[Dict[str, str]]:
    """Construct stateless single-turn 4-section evidence prompt for Senior Threat Intelligence Analyst."""
    search_queries = (context.web_history_signals or {}).get("queries", {})
    ti = context.threat_intel_signals or {}
    vt = ti.get("virustotal") if isinstance(ti.get("virustotal"), dict) else {}
    sb = ti.get("safe_browsing") if isinstance(ti.get("safe_browsing"), dict) else {}
    rdap = context.rdap_signals or {}

    vt_malicious = int(vt.get("malicious", 0) or 0)
    sb_threat = bool(sb.get("is_threat", False))
    is_blocked = bool(ti.get("is_blocked", False))
    brand_impersonation = bool(ti.get("brand_lookalike_detected", False))
    established_root = bool(rdap.get("is_established_domain"))

    all_external_clean = (
        not is_blocked
        and not sb_threat
        and vt_malicious == 0
        and not brand_impersonation
    )

    user_payload = {
        "target_url": context.url,
        "external_security_summary": {
            "all_external_engines_clean": all_external_clean,
            "google_safe_browsing_clean": not sb_threat,
            "virustotal_malicious_flags": vt_malicious,
            "virustotal_harmless_count": int(vt.get("harmless", 0) or 0),
            "domain_shield_clean": not brand_impersonation,
            "local_blocklist_match": is_blocked,
            "rdap_registered_domain": rdap.get("registered_domain"),
            "rdap_domain_age_days": rdap.get("domain_age_days"),
            "is_established_root_domain": established_root,
        },
        "1_url_and_domain_decomposition": context.domain_decomposition or {"full_url": context.url},
        "2_initial_ml_and_triggered_lexical_features": {
            "ml_classifier": context.ml_signal,
            "triggered_lexical_features": context.triggered_features,
        },
        "3_whois_rdap_registration_data": context.rdap_signals,
        "4_live_web_search_snippets": {
            "note": "Generic articles about abuse of a major cloud/form platform are NOT evidence that this URL is phishing.",
            "official_site_or_company": search_queries.get("official_site_or_company", []),
            "hostname_and_root_domain": search_queries.get("hostname_root_relation", []),
            "phishing_scam_malware_reports": search_queries.get("phishing_scam_malware", []),
        },
        "additional_security_telemetry": {
            "threat_intelligence": context.threat_intel_signals,
            "dns": context.dns_signals,
            "tls": context.tls_signals,
            "http": context.http_signals,
            "redirects": context.redirect_signals,
        },
    }

    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                "Adjudicate the URL risk strictly from the evidence below using stateless inference. "
                "First check for typosquatting/brand impersonation and TLS failures (do NOT invent a registrant_org if null/redacted). "
                "If no impersonation or abuse exists and external engines are clean on an established domain, classify as 'safe'. "
                "Respond strictly in JSON:\n\n"
                f"{json.dumps(user_payload, indent=2)}"
            ),
        },
    ]
