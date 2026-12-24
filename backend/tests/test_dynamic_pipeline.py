import csv
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pandas as pd
import pytest

from aegis_engine import AegisEngine
from cache import MemoryCache
from cyber_analysis import AnalyzerResult, CyberAnalysisResult, CyberOrchestrator, SecuritySignal
from cybersec_tools.reputation.rdap import RDAPClient
from cybersec_tools.reputation.web_history import WebHistoryScraper
from local_ai import AIConfig, LocalAIAnalyzer
from local_ai.parser import parse_ai_response
from local_ai.prompts import SYSTEM_PROMPT, build_ai_context, build_prompt_messages
from local_ai.providers import FakeLocalAIProvider, OllamaProvider
from ml_model.feature_extractor import (
    canonicalize_domain_target,
    decompose_domain,
    extract_enriched_features,
    extract_features,
)
from ml_model.feedback_logger import FeedbackLogger
from ml_model.model_loader import clear_model_cache, get_loaded_model
from ml_model.predictor import predict_url
from ml_model.retrain_catboost import retrain_catboost


def test_tldextract_subdomain_decomposition_and_enriched_features():
    d1 = decompose_domain("https://app.tenant-alpha.example.com/session/12345")
    assert d1["full_hostname"] == "app.tenant-alpha.example.com"
    assert d1["subdomain"] == "app.tenant-alpha"
    assert d1["registered_domain"] == "example.com"
    assert d1["suffix"] == "com"
    assert d1["subdomain_depth"] == 2

    d2 = decompose_domain("https://console.cloud.example.org/region/v2/home")
    assert d2["subdomain"] == "console.cloud"
    assert d2["registered_domain"] == "example.org"
    assert d2["subdomain_depth"] == 2

    d3 = decompose_domain("https://portal.gov.in/services")
    assert d3["registered_domain"] == "portal.gov.in"
    assert d3["suffix"] == "gov.in"
    assert d3["subdomain_depth"] == 0

    enriched = extract_enriched_features("https://console.cloud.example.org", domain_age_days=10000)
    assert enriched["domain_age_days"] == 10000.0
    assert enriched["is_established_domain"] == 1
    assert enriched["subdomain_depth"] == 2
    assert len(enriched) == len(extract_features("https://console.cloud.example.org")) + 3


def test_rdap_client_uses_registered_domain_and_whois_fallback(monkeypatch):
    client = RDAPClient(timeout=1.0)

    def fake_urlopen(*args, **kwargs):
        raise RuntimeError("RDAP unavailable")

    created = datetime.now(timezone.utc) - timedelta(days=3650)
    expires = datetime.now(timezone.utc) + timedelta(days=365)

    class FakeWhois:
        def whois(self, domain):
            assert domain == "example.com"
            return SimpleNamespace(
                creation_date=[created],
                expiration_date=expires,
                registrar="Example Registrar LLC",
                org="Example Organization Inc.",
                domain_name="EXAMPLE.COM",
            )

    monkeypatch.setattr("cybersec_tools.reputation.rdap.urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr("cybersec_tools.reputation.rdap.python_whois", FakeWhois())

    res = client.lookup_domain("https://docs.example.com")
    assert res.available is True
    assert res.data["registered_domain"] == "example.com"
    assert res.data["whois_fallback_used"] is True
    assert res.data["registrar"] == "Example Registrar LLC"
    assert res.data["registrant_org"] == "Example Organization Inc."
    assert res.data["domain_age_days"] >= 3649
    assert res.data["is_established_domain"] is True


def test_web_history_scraper_executes_three_targeted_ddg_queries():
    executed_queries = []

    def fake_search(query: str, max_results: int, timeout: float):
        executed_queries.append(query)
        return [
            {
                "title": f"Result for {query}",
                "href": "https://portal.example.org/",
                "snippet": "Official portal documentation and verified infrastructure.",
            }
        ]

    scraper = WebHistoryScraper(search_fn=fake_search)
    res = scraper.lookup_footprint("https://console.cloud.example.org")

    assert res.available is True
    assert res.data["registered_domain"] == "example.org"
    assert res.data["full_hostname"] == "console.cloud.example.org"
    assert '"example.org" official site OR company' in executed_queries
    assert '"console.cloud.example.org" "example.org"' in executed_queries
    assert '"example.org" phishing OR scam OR malware' in executed_queries
    assert len(executed_queries) == 3
    assert res.data["official_hits_count"] == 1


def test_ollama_provider_sends_stateless_json_schema_and_think_false(monkeypatch):
    captured = {}

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({
                "message": {
                    "content": json.dumps({
                        "verdict": "safe",
                        "confidence": 0.96,
                        "verified_entity": "Example Platform LLC",
                        "reason": "Root domain example.org has >10 years registration history and verified official presence.",
                    })
                }
            }).encode("utf-8")

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        return FakeResp()

    monkeypatch.setattr("local_ai.providers.ollama.urllib.request.urlopen", fake_urlopen)

    provider = OllamaProvider()
    assert provider.base_url == "http://127.0.0.1:11434"
    content = provider.generate(
        [
            {"role": "assistant", "content": "prior stale scan context must be stripped"},
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "{}"},
        ],
        model_override="qwen3:4b-instruct",
        temperature=0.0,
    )

    assert captured["url"] == "http://127.0.0.1:11434/api/chat"
    assert captured["payload"]["model"] == "qwen3:4b-instruct"
    # Verify strictly stateless [system, user] messages only (zero history bleed)
    assert len(captured["payload"]["messages"]) == 2
    assert captured["payload"]["messages"][0]["role"] == "system"
    assert captured["payload"]["messages"][1]["role"] == "user"
    # Verify explicit JSON schema passed in format and temperature=0.0
    fmt = captured["payload"]["format"]
    assert isinstance(fmt, dict)
    assert fmt.get("type") == "object"
    assert set(fmt.get("required", [])) == {
        "verdict",
        "confidence",
        "verified_entity",
        "reason",
        "impersonation_detected",
        "impersonated_brand",
        "official_domain",
        "impersonation_technique",
    }
    assert captured["payload"]["think"] is False
    assert captured["payload"]["options"]["temperature"] == 0.0

    parsed = parse_ai_response(content, "ollama", "qwen3:4b-instruct", 42.0)
    assert parsed.available is True
    assert parsed.verdict == "safe"
    assert parsed.confidence == pytest.approx(0.96)
    assert parsed.verified_entity == "Example Platform LLC"
    assert parsed.final_verdict == "SAFE"
    assert parsed.final_score <= 29


def test_aegis_engine_conditional_enrichment_override_and_feedback_logging(tmp_path):
    csv_path = tmp_path / "feedback_dataset.csv"
    logger = FeedbackLogger(csv_path=csv_path, confidence_threshold=0.85)

    target = "https://console.cloud.example.org"
    mock_predictor = MagicMock(return_value={
        "prediction": 1,
        "label": "PHISHING",
        "probability": 0.78,
        "threshold": 0.50,
        "model_version": "xgboost_v6",
        "domain_decomposition": decompose_domain(target),
        "triggered_features": {"num_subdomains": 2, "subdomain_length": 13},
    })

    mock_orchestrator = MagicMock()
    mock_orchestrator.analyze.return_value = CyberAnalysisResult(
        rdap=AnalyzerResult(
            available=True,
            status="success",
            data={
                "registered_domain": "example.org",
                "domain_age_days": 11000,
                "is_established_domain": True,
                "registrar": "Example Registrar Inc.",
                "registrant_org": "Example Organization",
            },
        ),
        web_history=AnalyzerResult(
            available=True,
            status="success",
            data={
                "registered_domain": "example.org",
                "queries": {
                    "official_site_or_company": [{"title": "Official Site", "href": "https://example.org", "snippet": "Verified cloud service"}],
                    "hostname_root_relation": [{"title": "Console Portal", "href": target, "snippet": "Official console"}],
                    "phishing_scam_malware": [],
                },
            },
        ),
        signals=[],
        total_time_ms=15.0,
    )

    llm_response = {
        "verdict": "safe",
        "confidence": 0.95,
        "verified_entity": "Example Organization",
        "reason": "Root domain example.org is >30 years old and subdomain is verified official infrastructure.",
    }
    ai_analyzer = LocalAIAnalyzer(
        config=AIConfig(enabled=True, model="qwen3:4b-instruct"),
        provider=FakeLocalAIProvider(response_dict=llm_response),
    )

    engine = AegisEngine(
        cache=MemoryCache(),
        predictor_fn=mock_predictor,
        cyber_orchestrator=mock_orchestrator,
        enable_cyber_analysis=True,
        ai_analyzer=ai_analyzer,
        enable_ai=True,
        feedback_logger=logger,
    )

    res = engine.analyze(target)
    assert res.classification == "SAFE"
    assert res.risk_score <= 29
    assert res.signals.get("enrichment_triggered") is True
    assert res.signals.get("feedback_logged") is True
    assert csv_path.exists()

    with open(csv_path, "r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1
    assert rows[0]["full_hostname"] == "console.cloud.example.org"
    assert rows[0]["registered_domain"] == "example.org"
    assert float(rows[0]["domain_age_days"]) == 11000.0
    assert int(rows[0]["is_established_domain"]) == 1
    assert int(rows[0]["subdomain_depth"]) == 2
    assert int(rows[0]["label"]) == 0


def test_retrain_catboost_merges_feedback_with_original_dataset(tmp_path):
    original_csv = tmp_path / "original.csv"
    feedback_csv = tmp_path / "feedback_dataset.csv"
    model_path = tmp_path / "phishguard_catboost.cbm"
    meta_path = tmp_path / "phishguard_catboost_meta.json"

    orig_rows = [
        {"url": "https://example.org", "label": 0},
        {"url": "https://docs.example.org", "label": 0},
        {"url": "https://developer.example.net", "label": 0},
        {"url": "https://portal.example.com/features", "label": 0},
        {"url": "https://support.example.org", "label": 0},
        {"url": "https://learn.example.net", "label": 0},
        {"url": "http://verify-login-update-account.example.invalid", "label": 1},
        {"url": "http://192.168.1.50/login/bank-update", "label": 1},
        {"url": "http://secure-billing-alert-verify.example.invalid", "label": 1},
        {"url": "http://account-locked-recover-session.example.invalid", "label": 1},
        {"url": "http://auth-credential-update-required.example.invalid", "label": 1},
        {"url": "http://password-reset-claim-verify.example.invalid", "label": 1},
    ]
    pd.DataFrame(orig_rows).to_csv(original_csv, index=False)

    fb_logger = FeedbackLogger(csv_path=feedback_csv, confidence_threshold=0.85)
    fb_logger.log_override(
        url="https://chat.tenant-a.example.com",
        ml_probability=0.82,
        ml_prediction=1,
        llm_verdict="safe",
        llm_confidence=0.95,
        verified_entity="Example Platform",
        domain_age_days=4000,
    )
    fb_logger.log_override(
        url="https://console.cloud.example.org",
        ml_probability=0.79,
        ml_prediction=1,
        llm_verdict="safe",
        llm_confidence=0.94,
        verified_entity="Example Cloud",
        domain_age_days=11000,
    )
    fb_logger.log_override(
        url="https://brand-spoof.verify-account-claim.example.invalid",
        ml_probability=0.22,
        ml_prediction=0,
        llm_verdict="malicious",
        llm_confidence=0.92,
        verified_entity="Unknown",
        domain_age_days=2,
    )

    try:
        train_res = retrain_catboost(
            feedback_csv=feedback_csv,
            original_data_path=original_csv,
            output_model_path=model_path,
            output_meta_path=meta_path,
            feedback_weight=10.0,
            iterations=40,
        )
        assert model_path.exists()
        assert meta_path.exists()
        assert train_res["metrics"]["original_samples"] == 12
        assert train_res["metrics"]["feedback_samples"] == 3

        artifact = get_loaded_model(model_path=model_path)
        assert artifact["model_type"] == "catboost"

        benign_pred = predict_url(
            "https://chat.tenant-a.example.com",
            model_path=model_path,
            domain_age_days=4000,
        )
        phish_pred = predict_url(
            "https://brand-spoof.verify-account-claim.example.invalid",
            model_path=model_path,
            domain_age_days=2,
        )
        assert benign_pred["model_version"] == "catboost_v1"
        assert benign_pred["prediction"] == 0
        assert phish_pred["prediction"] == 1
    finally:
        clear_model_cache()


def test_shortener_redirect_unwrapping_evaluates_final_destination():
    """Verify CyberOrchestrator + AegisEngine unwrap approved shorteners to their
    resolved destination, re-evaluate ML on the normalized destination, and isolate cache keys."""
    mock_redirects = MagicMock()
    mock_redirects.analyze.return_value = AnalyzerResult(
        available=True,
        status="success",
        data={
            "original_url": "https://tinyurl.com/synthetic-short-id",
            "final_url": "https://forms.platform.example.com/forms/d/e/1FAIpQLSfSyntheticToken/viewform",
            "redirect_count": 1,
            "redirect_chain": [
                "https://tinyurl.com/synthetic-short-id",
                "https://forms.platform.example.com/forms/d/e/1FAIpQLSfSyntheticToken/viewform",
            ],
            "hostname_changes": 1,
            "scheme_changes": 0,
        },
        signals=[],
    )

    observed_rdap_targets = []
    mock_rdap = MagicMock()
    mock_rdap.lookup_domain.side_effect = lambda u: (
        observed_rdap_targets.append(u),
        AnalyzerResult(
            available=True,
            status="success",
            data={"registered_domain": "example.com", "domain_age_days": 10000, "is_established_domain": True},
        ),
    )[1]

    observed_intel_targets = []
    mock_intel = MagicMock()
    mock_intel.lookup_url.side_effect = lambda u: (
        observed_intel_targets.append(u),
        AnalyzerResult(available=True, status="success", data={"matched": False}),
    )[1]

    mock_dns = MagicMock()
    mock_dns.analyze.return_value = AnalyzerResult(available=True, status="success")
    mock_http = MagicMock()
    mock_http.analyze.return_value = AnalyzerResult(available=True, status="success", data={"status_code": 200})
    mock_tls = MagicMock()
    mock_tls.analyze.return_value = AnalyzerResult(available=True, status="success")
    mock_web_hist = MagicMock()
    mock_web_hist.lookup_footprint.return_value = AnalyzerResult(available=True, status="success", data={"queries": {}})

    orchestrator = CyberOrchestrator(
        dns_analyzer=mock_dns,
        http_analyzer=mock_http,
        tls_analyzer=mock_tls,
        redirect_analyzer=mock_redirects,
        threat_intel_provider=mock_intel,
        rdap_client=mock_rdap,
        web_history_scraper=mock_web_hist,
    )

    observed_ml_targets = []

    def fake_predictor(target: str):
        observed_ml_targets.append(target)
        if "tinyurl.com" in target:
            return {"prediction": 1, "label": "PHISHING", "probability": 0.99, "model_version": "xgboost_v6"}
        return {"prediction": 0, "label": "BENIGN", "probability": 0.04, "model_version": "xgboost_v6"}

    engine = AegisEngine(
        cache=MemoryCache(),
        predictor_fn=fake_predictor,
        cyber_orchestrator=orchestrator,
        enable_cyber_analysis=True,
        enable_ai=False,
    )

    res = engine.analyze("https://tinyurl.com/synthetic-short-id")
    dest = "https://forms.platform.example.com/forms/d/e/1FAIpQLSfSyntheticToken/viewform"
    assert observed_rdap_targets == [dest]
    assert observed_intel_targets == [dest]
    # Destination ML must receive normalized domain without random form token path
    assert observed_ml_targets[-1] == "https://forms.platform.example.com"
    assert res.classification == "SAFE"
    assert res.risk_score == 4
    assert res.signals["resolved_destination"] == dest
    assert res.signals["wrapper_ml_probability"] == pytest.approx(0.99)
    assert any("unwrapped safely" in r.lower() for r in res.reasons)

    ctx = build_ai_context(res)
    assert ctx.redirect_signals["final_url"] == dest
    assert len(ctx.redirect_signals["redirect_chain"]) == 2
    assert ctx.redirect_signals["destination_domain_decomposition"]["registered_domain"] == "example.com"

    # Sibling short link must NOT collide with cached short-id result
    res2 = engine.analyze("https://tinyurl.com/other-link")
    assert res2.cached is False

    # Approved shorteners from registry must keep path keys distinct
    for short_host in ("dub.sh", "forms.gle", "aka.ms", "rb.gy"):
        c = canonicalize_domain_target(f"https://{short_host}/sample-code-123")
        assert c["is_path_preserved"] is True
        assert c["cache_key"] == f"{short_host}/sample-code-123"


def test_long_form_path_normalization_and_clean_external_summary_for_llm():
    """Verify random form/document path IDs are stripped before LLM lexical reporting
    and clean external signals are summarized explicitly in the stateless prompt."""
    mock_predictor = MagicMock(return_value={
        "prediction": 1,
        "label": "PHISHING",
        "probability": 0.9915,
        "threshold": 0.7125,
        "model_version": "xgboost_v6",
    })

    mock_orchestrator = MagicMock()
    mock_orchestrator.analyze.return_value = CyberAnalysisResult(
        rdap=AnalyzerResult(
            available=True,
            status="success",
            data={
                "registered_domain": "example.com",
                "domain_age_days": 10200,
                "is_established_domain": True,
                "registrar": "Example Registrar",
                "registrant_org": "Example LLC",
            },
        ),
        threat_intel=AnalyzerResult(
            available=True,
            status="success",
            data={
                "matched": False,
                "is_blocked": False,
                "virustotal": {"available": True, "malicious": 0, "harmless": 60},
                "safe_browsing": {"available": True, "is_threat": False},
                "brand_lookalike": None,
            },
        ),
        web_history=AnalyzerResult(
            available=True,
            status="success",
            data={
                "registered_domain": "example.com",
                "queries": {
                    "official_site_or_company": [{"title": "Official Forms Service", "href": "https://forms.example.com"}],
                    "hostname_root_relation": [],
                    "phishing_scam_malware": [{"title": "Generic phishing articles about online forms", "href": "https://news.example.org"}],
                },
            },
        ),
        signals=[
            SecuritySignal("threat_intel", "virustotal_clean", "info", "VirusTotal reputation clean"),
            SecuritySignal("rdap", "established_domain_age", "info", "Registered root domain is established"),
        ],
    )

    llm_response = {
        "verdict": "safe",
        "confidence": 0.96,
        "verified_entity": "Example LLC",
        "reason": "Clean Google Safe Browsing, 0 VirusTotal flags, and established 28-year root domain.",
    }
    fake_provider = FakeLocalAIProvider(response_dict=llm_response)
    engine = AegisEngine(
        cache=MemoryCache(),
        predictor_fn=mock_predictor,
        cyber_orchestrator=mock_orchestrator,
        enable_cyber_analysis=True,
        ai_analyzer=LocalAIAnalyzer(config=AIConfig(enabled=True, model="qwen3:4b-instruct"), provider=fake_provider),
        enable_ai=True,
    )

    raw_form_url = "https://forms.example.com/forms/d/e/1FAIpQLSfDummyLongRandomTokenXYZ12345/viewform"
    res = engine.analyze(raw_form_url)
    assert res.classification == "SAFE"
    assert res.risk_score <= 29

    ctx = build_ai_context(res)
    assert ctx.domain_decomposition["full_url"] == "https://forms.example.com"
    assert "url_length" not in ctx.triggered_features or ctx.triggered_features.get("url_length", 0) < 40
    messages = build_prompt_messages(ctx)
    assert len(messages) == 2
    payload = json.loads(messages[1]["content"].split("\n\n", 1)[1])
    assert payload["external_security_summary"]["all_external_engines_clean"] is True
    assert payload["external_security_summary"]["is_established_root_domain"] is True
