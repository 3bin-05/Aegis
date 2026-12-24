import io
import json
import socket
import urllib.error
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from api.app import app
from api.dependencies import get_aegis_engine, reset_aegis_engine
from aegis_engine import AegisEngine
from cache import MemoryCache
from cyber_analysis.resilience import (
    CircuitBreaker,
    reset_all_circuit_breakers,
    retry_with_backoff,
)
from cybersec_tools.reputation.safe_browsing import GoogleSafeBrowsingClient
from cybersec_tools.reputation.virustotal import VirusTotalClient


@pytest.fixture(autouse=True)
def _clean_breakers():
    reset_all_circuit_breakers()
    app.dependency_overrides.clear()
    reset_aegis_engine()
    yield
    reset_all_circuit_breakers()
    app.dependency_overrides.clear()
    reset_aegis_engine()


def test_circuit_breaker_opens_and_recovers():
    cb = CircuitBreaker("test_dep", failure_threshold=2, recovery_timeout_seconds=1.0)
    assert cb.allow_request() is True
    assert cb.state == "closed"

    cb.record_failure()
    assert cb.allow_request() is True
    cb.record_failure()
    assert cb.state == "open"
    assert cb.allow_request() is False

    cb.record_success()
    assert cb.state == "closed"
    assert cb.allow_request() is True


def test_retry_with_backoff_retries_429_and_recovers(monkeypatch):
    monkeypatch.setattr("cyber_analysis.resilience.time.sleep", lambda _: None)
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise urllib.error.HTTPError("https://api.example", 429, "Too Many Requests", {}, io.BytesIO(b""))
        return {"ok": True}

    assert retry_with_backoff(flaky, max_retries=1, base_delay_seconds=0.01) == {"ok": True}
    assert calls["n"] == 2


def test_virustotal_and_safebrowsing_degraded_and_circuit_breaker(monkeypatch):
    monkeypatch.setattr("cyber_analysis.resilience.time.sleep", lambda _: None)

    def raise_timeout(*args, **kwargs):
        raise socket.timeout("read timed out")

    monkeypatch.setattr("cybersec_tools.reputation.virustotal.urllib.request.urlopen", raise_timeout)
    monkeypatch.setattr("cybersec_tools.reputation.safe_browsing.urllib.request.urlopen", raise_timeout)

    vt = VirusTotalClient(api_key="dummy-key", timeout=0.5)
    for _ in range(4):
        res = vt.lookup_url("https://example.org")
        assert res["available"] is False
        assert res["status"] == "DEGRADED / TIMEOUT"

    # Circuit breaker is now OPEN and fast-fails without invoking urlopen
    res_open = vt.lookup_url("https://example.org")
    assert res_open["status"] == "DEGRADED / CIRCUIT_OPEN"

    gsb = GoogleSafeBrowsingClient(api_key="dummy-key", timeout=0.5)
    res_gsb = gsb.lookup_url("https://example.org")
    assert res_gsb["available"] is False
    assert res_gsb["status"] == "DEGRADED / TIMEOUT"


def test_api_validation_blocks_dangerous_schemes_and_excessive_batch():
    with TestClient(app) as client:
        for bad_url in ("javascript:alert(1)", "file:///etc/passwd", "data:text/html,hi"):
            resp = client.post("/api/v1/analyze", json={"url": bad_url})
            assert resp.status_code == 422
            assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

        oversized_batch = [f"https://site{i}.example.org" for i in range(26)]
        resp_batch = client.post("/api/v1/analyze-batch", json={"urls": oversized_batch})
        assert resp_batch.status_code == 422
        assert resp_batch.json()["error"]["code"] == "VALIDATION_ERROR"


def test_deep_health_and_security_headers_and_legacy_alias():
    def ok_pred(url: str):
        return {"url": url, "prediction": 0, "probability": 0.04, "label": "legitimate", "model_version": "xgboost_v6"}

    engine = AegisEngine(
        cache=MemoryCache(),
        predictor_fn=ok_pred,
        enable_cyber_analysis=False,
        enable_ai=False,
    )
    app.dependency_overrides[get_aegis_engine] = lambda: engine

    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        hd = h.json()
        assert hd["status"] == "ok"
        assert "subsystems" in hd
        assert hd["subsystems"]["ml_model"]["ready"] is True
        assert "ollama" in hd["subsystems"]
        assert "firebase" in hd["subsystems"]

        # Verify security headers & X-Request-ID correlation header
        assert h.headers.get("X-Content-Type-Options") == "nosniff"
        assert h.headers.get("X-Frame-Options") == "DENY"
        assert h.headers.get("Referrer-Policy") == "no-referrer"
        assert bool(h.headers.get("X-Request-ID"))

        # Verify /api/analyze alias works identically to /api/v1/analyze
        alias_resp = client.post("/api/analyze", json={"url": "https://example.org"})
        assert alias_resp.status_code == 200
        assert alias_resp.json()["classification"] == "SAFE"
