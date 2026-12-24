import json
import logging
import os
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from .env before any module reads them
_env_path = Path(__file__).parent.parent / ".env"
load_dotenv(dotenv_path=_env_path, override=True)

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from ml_model.exceptions import InvalidURLError, MLError
from aegis_engine.exceptions import EngineError
from api.middleware import setup_middleware, request_id_ctx
from api.routes import health_router, analysis_router
from api.routes.analysis import legacy_router as analysis_legacy_router
from api.errors import (
    invalid_url_exception_handler,
    ml_exception_handler,
    validation_exception_handler,
    engine_exception_handler,
    http_exception_handler,
    unhandled_exception_handler,
)


class StructuredJsonFormatter(logging.Formatter):
    """Formats application logs as structured single-line JSON with X-Request-ID correlation."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_ctx.get("-"),
            "thread": record.threadName,
            "message": record.getMessage(),
        }
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_entry, ensure_ascii=False)


def _configure_logging() -> None:
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredJsonFormatter())
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            if not isinstance(handler.formatter, StructuredJsonFormatter):
                handler.setFormatter(StructuredJsonFormatter())
    root_logger.setLevel(logging.INFO)


_configure_logging()
logger = logging.getLogger("aegis.api")


def _warm_up_local_ai() -> None:
    if os.getenv("AEGIS_AI_ENABLED", "false").lower() != "true":
        return
    try:
        from local_ai.config import AIConfig
        from local_ai.providers import OllamaProvider

        cfg = AIConfig()
        if cfg.provider.lower() == "ollama":
            provider = OllamaProvider(base_url=cfg.base_url, default_model=cfg.model)
            if provider.health_check():
                warmed = provider.warm_up(cfg.model)
                logger.info("Ollama model '%s' warm-up completed (ok=%s).", cfg.model, warmed)
    except Exception as err:
        logger.debug("Ollama warm-up skipped: %s", err)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    threading.Thread(target=_warm_up_local_ai, daemon=True, name="ollama-warmup").start()
    yield


def create_app() -> FastAPI:
    """Factory function to build and configure the FastAPI application."""
    app = FastAPI(
        title="Aegis Backend",
        description="AI-assisted phishing prevention backend",
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    setup_middleware(app)

    app.add_exception_handler(InvalidURLError, invalid_url_exception_handler)
    app.add_exception_handler(MLError, ml_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(EngineError, engine_exception_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    app.include_router(health_router)
    app.include_router(analysis_router)
    app.include_router(analysis_legacy_router)

    return app


app = create_app()
