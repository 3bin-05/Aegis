import json
import os
import urllib.request
from typing import Dict, Any
from fastapi import APIRouter, Depends

from api.schemas.health import HealthResponse, ReadinessChecks, ReadinessResponse
from api.dependencies import get_aegis_engine
from aegis_engine import AegisEngine
from cyber_analysis.resilience import get_all_circuit_breaker_states
from firebase.firebase_config import get_firebase_project_id, get_firebase_api_key
from ml_model import get_loaded_model
from local_ai.config import AIConfig
from local_ai.models import AIStatus

router = APIRouter(tags=["Health"])


def _probe_ollama_tags(base_url: str, model_name: str, timeout: float = 1.0) -> Dict[str, Any]:
    """Quick live probe against local Ollama /api/tags without blocking."""
    clean_base = base_url.rstrip("/")
    tags_url = f"{clean_base}/api/tags"
    try:
        req = urllib.request.Request(
            tags_url,
            headers={"User-Agent": "AegisHealthProbe/1.0"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return {"online": False, "model": model_name, "model_available": False, "endpoint": tags_url}
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            installed = [str(m.get("name", "")).lower() for m in data.get("models", []) if isinstance(m, dict)]
            target = model_name.strip().lower()
            found = any(
                target == m
                or f"{target}:latest" == m
                or m.startswith(f"{target}:")
                or target.split(":")[0] == m.split(":")[0]
                for m in installed
            )
            return {
                "online": True,
                "model": model_name,
                "model_available": found,
                "endpoint": tags_url,
            }
    except Exception:
        return {"online": False, "model": model_name, "model_available": False, "endpoint": tags_url}


@router.get("/", summary="Root API welcome index")
def root_index() -> dict:
    """Root index endpoint providing service status and documentation links."""
    return {
        "service": "aegis-backend",
        "status": "online",
        "version": "1.0.0",
        "docs_url": "/docs",
        "redoc_url": "/redoc",
        "health_url": "/api/v1/health",
        "ready_url": "/api/v1/ready",
        "message": "AEGIS Backend API is operational. Visit /docs for interactive Swagger UI."
    }


@router.get("/health", response_model=HealthResponse, summary="Deep health diagnostics endpoint")
@router.get("/api/v1/health", response_model=HealthResponse, summary="Deep health diagnostics endpoint (v1)")
def health_check() -> HealthResponse:
    """Inspects live ML model weights in memory, Firebase config readiness,
    and local Ollama /api/tags model availability with a 1s non-blocking timeout."""
    # 1. ML model weights in memory
    ml_ready = False
    ml_type = "unknown"
    try:
        artifact = get_loaded_model()
        ml_ready = artifact is not None and artifact.get("model") is not None
        ml_type = str(artifact.get("model_type", "xgboost")) if isinstance(artifact, dict) else "unknown"
    except Exception:
        ml_ready = False

    # 2. Firebase Firestore config readiness
    project_id = get_firebase_project_id()
    api_key = get_firebase_api_key()
    fb_configured = bool(project_id and api_key)

    # 3. Ollama live /api/tags probe
    ai_cfg = AIConfig()
    if ai_cfg.enabled and ai_cfg.provider.lower() == "ollama":
        ollama_diag = _probe_ollama_tags(ai_cfg.base_url, ai_cfg.model, timeout=1.0)
    else:
        ollama_diag = {"online": False, "enabled": ai_cfg.enabled, "model": ai_cfg.model, "model_available": False}

    overall = "ok" if ml_ready else "degraded"

    return HealthResponse(
        status=overall,
        service="aegis-backend",
        version="1.0.0",
        subsystems={
            "ml_model": {"ready": ml_ready, "model_type": ml_type},
            "firebase": {"configured": fb_configured, "project_id": project_id or None},
            "ollama": ollama_diag,
        },
        circuit_breakers=get_all_circuit_breaker_states(),
    )


@router.get("/ready", response_model=ReadinessResponse, summary="Service readiness check endpoint")
@router.get("/api/v1/ready", response_model=ReadinessResponse, summary="Service readiness check endpoint (v1)")
def readiness_check(engine: AegisEngine = Depends(get_aegis_engine)) -> ReadinessResponse:
    """Check subsystem readiness for accepting analysis traffic."""
    try:
        model = get_loaded_model()
        ml_status = "ready" if model is not None else "not_ready"
    except Exception:
        ml_status = "not_ready"

    cyber_status = "ready" if engine.enable_cyber_analysis else "disabled"

    ai_status = "disabled"
    if engine.enable_ai and engine.ai_analyzer:
        try:
            if not engine.ai_analyzer.config.enabled:
                ai_status = AIStatus.DISABLED
            elif not engine.ai_analyzer.provider.health_check():
                ai_status = AIStatus.UNAVAILABLE
            elif not engine.ai_analyzer.provider.is_model_available(engine.ai_analyzer.config.model):
                ai_status = AIStatus.MODEL_NOT_FOUND
            else:
                ai_status = "available"
        except Exception:
            ai_status = AIStatus.UNAVAILABLE

    overall_status = "ready" if ml_status == "ready" else "not_ready"

    return ReadinessResponse(
        status=overall_status,
        checks=ReadinessChecks(
            ml_model=ml_status,
            cyber_analysis=cyber_status,
            local_ai=str(ai_status)
        )
    )
