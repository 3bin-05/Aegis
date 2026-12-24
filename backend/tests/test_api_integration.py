import pytest
import concurrent.futures
from fastapi.testclient import TestClient
from api.app import app
from api.dependencies import get_aegis_engine, reset_aegis_engine
from aegis_engine import AegisEngine
from local_ai.providers import FakeLocalAIProvider
from local_ai import LocalAIAnalyzer
from local_ai.config import AIConfig
from cache import MemoryCache


@pytest.fixture
def client():
    reset_aegis_engine()
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    reset_aegis_engine()


def fake_predictor(url: str):
    return {
        "url": url,
        "prediction": 0,
        "probability": 0.10,
        "label": "legitimate",
        "model_version": "xgboost_v6",
    }


def test_full_pipeline_integration(client):
    fake_provider = FakeLocalAIProvider(
        response_dict={
            "summary": "Synthetic AI summary for test",
            "risk_assessment": "The evidence supports the classification based on ML probability.",
            "key_findings": ["ML probability evaluated for target URL"],
            "supporting_signals": ["ml_probability"],
            "conflicting_signals": [],
            "uncertainties": []
        }
    )
    ai_analyzer = LocalAIAnalyzer(
        config=AIConfig(enabled=True, model="qwen3:4b-instruct"),
        provider=fake_provider,
    )
    cache = MemoryCache()
    engine = AegisEngine(
        cache=cache,
        predictor_fn=fake_predictor,
        enable_cyber_analysis=False,
        ai_analyzer=ai_analyzer,
        enable_ai=True,
    )
    app.dependency_overrides[get_aegis_engine] = lambda: engine

    response = client.post(
        "/api/v1/analyze",
        json={"url": "https://secure-login-example.org"},
        headers={"X-Request-ID": "test-req-12345"}
    )
    assert response.status_code == 200
    data = response.json()

    # Verify response structure
    assert data["url"] == "https://secure-login-example.org"
    assert data["classification"] == "SAFE"
    assert 0 <= data["risk_score"] <= 100
    assert data["cached"] is False
    assert data["model_version"] == "xgboost_v6"
    assert "reasons" in data
    assert "signals" in data
    assert "ai" in data
    assert data["ai"]["available"] is True
    assert data["ai"]["summary"] == "Synthetic AI summary for test"

    # Verify request ID header
    assert response.headers.get("X-Request-ID") == "test-req-12345"

    app.dependency_overrides.clear()


def test_ssrf_url_protection_via_api(client):
    """Verify that localhost/internal IPs trigger SSRF protection inside Aegis pipeline."""
    cache = MemoryCache()
    engine = AegisEngine(
        cache=cache,
        predictor_fn=fake_predictor,
        enable_cyber_analysis=True,
        enable_ai=False,
    )
    app.dependency_overrides[get_aegis_engine] = lambda: engine

    response = client.post("/api/v1/analyze", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert response.status_code == 200
    data = response.json()

    # Check if SSRF status is reported inside cyber_analysis http result
    signals = data.get("signals", {})
    cyber_res = signals.get("cyber_analysis", {})
    http_res = cyber_res.get("http", {})
    dns_res = cyber_res.get("dns", {})

    is_blocked = (http_res.get("status") == "ssrf_blocked") or (dns_res.get("status") == "ssrf_blocked")
    assert is_blocked, "SSRF protection should mark status as ssrf_blocked for metadata IP"

    app.dependency_overrides.clear()


def test_cors_headers(client):
    response = client.options(
        "/api/v1/analyze",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
        }
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") in ["http://localhost:3000", "*"]


def test_concurrent_api_requests(client):
    cache = MemoryCache()
    engine = AegisEngine(
        cache=cache,
        predictor_fn=fake_predictor,
        enable_cyber_analysis=False,
        enable_ai=False,
    )
    app.dependency_overrides[get_aegis_engine] = lambda: engine

    urls = [f"https://example{i}.org" for i in range(10)]

    def make_req(target_url):
        return client.post("/api/v1/analyze", json={"url": target_url})

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(make_req, u) for u in urls]
        results = [f.result() for f in concurrent.futures.as_completed(futures)]

    assert len(results) == 10
    for res in results:
        assert res.status_code == 200
        assert res.json()["classification"] == "SAFE"

    app.dependency_overrides.clear()


def test_analyze_batch_concurrent_dedup_and_error_isolation(client):
    cache = MemoryCache()

    def mixed_predictor(url: str):
        if "phishing-trap" in url:
            return {
                "url": url,
                "prediction": 1,
                "probability": 0.92,
                "label": "phishing",
                "model_version": "xgboost_v6",
            }
        return fake_predictor(url)

    engine = AegisEngine(
        cache=cache,
        predictor_fn=mixed_predictor,
        enable_cyber_analysis=False,
        enable_ai=False,
    )
    app.dependency_overrides[get_aegis_engine] = lambda: engine

    response = client.post(
        "/api/v1/analyze-batch",
        json={
            "urls": [
                "https://example.com/",
                "https://example.com",
                "https://phishing-trap.example.org/login",
                "   ",
            ],
            "source": "search_guard",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 2
    assert len(data["results"]) == 2

    by_req = {item["requested_url"]: item for item in data["results"]}
    assert "https://example.com/" in by_req
    assert by_req["https://example.com/"]["classification"] == "SAFE"
    assert by_req["https://example.com/"]["verdict"] == "SAFE"
    assert by_req["https://example.com/"]["action"] == "ALLOW"
    assert isinstance(by_req["https://example.com/"]["reasons"], list)

    phish = by_req["https://phishing-trap.example.org/login"]
    assert phish["classification"] in ("SUSPICIOUS", "MALICIOUS")
    assert phish["risk_score"] >= 30
    assert len(phish["reasons"]) >= 1

    app.dependency_overrides.clear()


def test_domain_canonicalization_and_30day_firebase_ttl():
    from ml_model.feature_extractor import canonicalize_domain_target
    from firebase.firestore import FirebaseDomainStore, THIRTY_DAYS_MS, domain_doc_id

    c1 = canonicalize_domain_target("https://workspace.example.org/c/9f8a7b6c-1234-5678?utm_source=test")
    assert c1["cache_key"] == "workspace.example.org"
    assert c1["analysis_url"] == "https://workspace.example.org"
    assert c1["is_path_preserved"] is False

    c2 = canonicalize_domain_target("https://www.search.example.net/search?q=demo")
    assert c2["cache_key"] == "www.search.example.net"
    assert c2["analysis_url"] == "https://www.search.example.net"

    c3 = canonicalize_domain_target("https://bit.ly/3xYzAbC?utm_medium=email")
    assert c3["cache_key"] == "bit.ly/3xYzAbC"
    assert c3["is_path_preserved"] is True

    assert domain_doc_id("workspace.example.org") == "workspace.example.org"
    assert domain_doc_id("bit.ly/3xYzAbC") == "bit.ly__3xYzAbC"

    store = FirebaseDomainStore(ttl_ms=THIRTY_DAYS_MS)
    import time
    now_ms = int(time.time() * 1000)
    assert store._is_fresh({"scanned_at_ms": now_ms - 1000, "model_version": "xgboost_v6"}, "xgboost_v6") is True
    assert store._is_fresh({"scanned_at_ms": now_ms - THIRTY_DAYS_MS - 1000, "model_version": "xgboost_v6"}, "xgboost_v6") is False


def test_batch_deduplicates_deep_session_urls_to_single_domain(client):
    call_count = {"n": 0}

    def counting_predictor(url: str):
        call_count["n"] += 1
        assert url in ("https://workspace.example.org", "https://bit.ly/3xYzAbC")
        return fake_predictor(url)

    engine = AegisEngine(
        cache=MemoryCache(),
        predictor_fn=counting_predictor,
        enable_cyber_analysis=False,
        enable_ai=False,
    )
    app.dependency_overrides[get_aegis_engine] = lambda: engine

    response = client.post(
        "/api/v1/analyze-batch",
        json={
            "urls": [
                "https://workspace.example.org/c/9f8a7b6c-1111",
                "https://workspace.example.org/c/aaaaaaaa-2222?token=secret",
                "https://bit.ly/3xYzAbC?utm_source=mail",
            ],
            "source": "gmail_guard",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 2
    assert call_count["n"] == 2
    keys = {item["domain_key"] for item in data["results"]}
    assert keys == {"workspace.example.org", "bit.ly/3xYzAbC"}
    assert all(item["scanned_at"] for item in data["results"])

    app.dependency_overrides.clear()
