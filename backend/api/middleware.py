import contextvars
import os
import re
import time
import uuid
import threading
import logging
from collections import deque
from typing import Dict, List
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

logger = logging.getLogger("aegis.api")

# Context variable propagated into structured logs for per-request X-Request-ID correlation
request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")

SAFE_REQUEST_ID_REGEX = re.compile(r"^[a-zA-Z0-9\-_]{1,128}$")

DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]


def get_cors_origin_regex() -> str:
    ext_id = os.getenv("AEGIS_EXTENSION_ID", "").strip()
    if ext_id and re.fullmatch(r"[a-p]{32}", ext_id):
        return rf"^(chrome-extension://{ext_id}|http://(localhost|127\.0\.0\.1)(:\d+)?)$"
    return r"^(chrome-extension://[a-p]{32}|http://(localhost|127\.0\.0\.1)(:\d+)?)$"


class RequestIdMiddleware(BaseHTTPMiddleware):
    """Attach unique X-Request-ID to incoming request state, log context, and outgoing response header."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        incoming_id = request.headers.get("X-Request-ID")
        if incoming_id and SAFE_REQUEST_ID_REGEX.match(incoming_id):
            request_id = incoming_id
        else:
            request_id = str(uuid.uuid4())

        request.state.request_id = request_id
        token = request_id_ctx.set(request_id)
        try:
            response = await call_next(request)
            response.headers["X-Request-ID"] = request_id
            return response
        finally:
            request_id_ctx.reset(token)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach strict HTTP security headers to all API responses."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window per-client rate limiter protecting analysis endpoints from floods."""

    RATE_LIMITED_PATHS = {
        "/api/analyze",
        "/api/analyze-batch",
        "/api/v1/analyze",
        "/api/v1/analyze-url",
        "/api/v1/analyze-batch",
        "/api/v1/analyze/batch",
    }

    def __init__(self, app, max_requests_per_minute: int = 180):
        super().__init__(app)
        self.max_requests_per_minute = max(
            10,
            int(os.getenv("AEGIS_RATE_LIMIT_PER_MIN", str(max_requests_per_minute))),
        )
        self._window_seconds = 60.0
        self._hits: Dict[str, deque] = {}
        self._lock = threading.Lock()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method == "POST" and request.url.path in self.RATE_LIMITED_PATHS:
            client_ip = (request.client.host if request.client else None) or "unknown"
            now = time.monotonic()
            cutoff = now - self._window_seconds

            with self._lock:
                dq = self._hits.setdefault(client_ip, deque())
                while dq and dq[0] < cutoff:
                    dq.popleft()
                if len(dq) >= self.max_requests_per_minute:
                    return JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={
                            "error": {
                                "code": "RATE_LIMIT_EXCEEDED",
                                "message": "Too many analysis requests; please slow down and retry shortly.",
                            }
                        },
                        headers={"Retry-After": "10"},
                    )
                dq.append(now)

        return await call_next(request)


def parse_cors_origins() -> List[str]:
    cors_env = os.getenv("AEGIS_CORS_ORIGINS", "")
    if not cors_env.strip():
        return list(DEFAULT_ALLOWED_ORIGINS)
    parsed = [o.strip() for o in cors_env.split(",") if o.strip()]
    origins = [o for o in parsed if not o.startswith("chrome-extension://*")]
    for def_orig in DEFAULT_ALLOWED_ORIGINS:
        if def_orig not in origins:
            origins.append(def_orig)
    return origins


def setup_middleware(app: FastAPI) -> None:
    origins = parse_cors_origins()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_origin_regex=get_cors_origin_regex(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "X-Request-ID", "Authorization"],
        expose_headers=["X-Request-ID"],
    )

    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestIdMiddleware)
