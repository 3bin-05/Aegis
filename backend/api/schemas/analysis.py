import os
import uuid
from urllib.parse import urlparse
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field, field_validator


MAX_URL_LENGTH_DEFAULT = 8192


def get_max_url_length() -> int:
    try:
        return int(os.getenv("AEGIS_MAX_URL_LENGTH", str(MAX_URL_LENGTH_DEFAULT)))
    except ValueError:
        return MAX_URL_LENGTH_DEFAULT


class ClassificationEnum(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"

    @classmethod
    def _missing_(cls, value):
        if isinstance(value, str) and value.upper() == "CRITICAL":
            return cls.MALICIOUS
        return super()._missing_(value)


UNSAFE_SCHEMES = {"javascript", "data", "file", "vbscript", "about", "chrome", "chrome-extension"}


def _validate_url_string(v: str, *, allow_blank: bool = False) -> str:
    stripped = (v or "").strip()
    if not stripped:
        if allow_blank:
            return v
        raise ValueError("URL cannot be empty or whitespace-only")

    max_len = get_max_url_length()
    if len(v) > max_len:
        raise ValueError(f"URL length exceeds maximum allowed limit ({max_len} characters)")

    # Block dangerous schemes explicitly even if malformed
    lower = stripped.lower()
    if ":" in lower:
        prefix = lower.split(":", 1)[0]
        if "://" in lower:
            scheme = lower.split("://", 1)[0]
            if scheme not in ("http", "https"):
                raise ValueError(f"Unsupported URL scheme '{scheme}'; only http and https are allowed")
        elif prefix in UNSAFE_SCHEMES:
            raise ValueError(f"Unsafe URL scheme '{prefix}:' is not allowed")

    try:
        parsed = urlparse(stripped if "://" in stripped else f"https://{stripped}")
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'; only http and https are allowed")
        _ = parsed.port  # triggers ValueError on malformed IPv6/port
        if not parsed.hostname:
            raise ValueError("URL must include a valid hostname")
    except ValueError as exc:
        raise ValueError(f"Invalid URL format: {exc}") from exc

    return v


class AnalyzeRequest(BaseModel):
    url: str = Field(
        ...,
        description="The URL string to analyze for phishing threats.",
        min_length=1,
    )
    source: Optional[str] = Field(
        default="dashboard",
        description="Source of request: dashboard, chrome_extension, etc."
    )

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        return _validate_url_string(v, allow_blank=False)


class AnalyzeResponse(BaseModel):
    url: str = Field(..., description="Canonicalized URL analyzed")
    classification: ClassificationEnum = Field(..., description="Final risk classification (SAFE, SUSPICIOUS, CRITICAL)")
    risk_score: int = Field(..., ge=0, le=100, description="Risk score between 0 and 100")
    reasons: List[str] = Field(default_factory=list, description="List of human-readable security risk factors")
    signals: Dict[str, Any] = Field(default_factory=dict, description="Raw feature signals from ML and cybersecurity modules")
    ai: Optional[Dict[str, Any]] = Field(default=None, description="Optional local AI advisory analysis result")
    model_version: str = Field(..., description="Active XGBoost model version")
    cached: bool = Field(..., description="Whether the result was retrieved from Trust Cache")
    analysis_time_ms: float = Field(..., description="Total analysis duration in milliseconds")
    scan_id: Optional[str] = Field(default=None, description="Unique scan identifier")
    action: Optional[str] = Field(default="ALLOW", description="Policy action (ALLOW, WARN, BLOCK)")
    status: Optional[str] = Field(default="completed", description="Scan execution status")
    verdict: Optional[str] = Field(default=None, description="Verdict matching classification")
    created_at: Optional[str] = Field(default=None, description="ISO timestamp of analysis")
    checks: Optional[Dict[str, Any]] = Field(default=None, description="Detailed subsystem checks breakdown for UI")
    domain_impersonation: Optional[Dict[str, Any]] = Field(default=None, description="DomainShield brand impersonation detection")
    ai_explanation: Optional[Dict[str, Any]] = Field(default=None, description="Human-readable structured AI explanation")
    normalized_url: Optional[str] = Field(default=None, description="Normalized target URL")
    confidence_level: Optional[str] = Field(default="HIGH", description="Confidence level (HIGH, MEDIUM, LOW)")
    reason: Optional[str] = Field(default=None, description="Primary human-readable reason summary")
    fallback_triggered: bool = Field(default=False, description="Whether fallback pipeline was activated")
    requested_url: Optional[str] = Field(default=None, description="Original URL submitted before canonicalization")
    domain_key: Optional[str] = Field(default=None, description="Canonical domain key used for caching and persistence")
    scanned_at: Optional[str] = Field(default=None, description="ISO timestamp when the domain was last scanned")
    error: Optional[str] = Field(default=None, description="Error message when analysis failed for this item")


class BatchAnalyzeRequest(BaseModel):
    urls: List[str] = Field(
        ...,
        description="List of target URLs to analyze in batch for search results annotations.",
        max_length=25
    )
    source: Optional[str] = Field(
        default="search_guard",
        description="Source client identifier"
    )
    skip_ai: Optional[bool] = Field(
        default=False,
        description="Optional flag to bypass local LLM analysis during high-volume SERP scans"
    )

    @field_validator("urls")
    @classmethod
    def validate_urls(cls, items: List[str]) -> List[str]:
        for item in items:
            if item and item.strip():
                _validate_url_string(item, allow_blank=True)
        return items


class BatchAnalyzeResponse(BaseModel):
    results: List[AnalyzeResponse] = Field(default_factory=list, description="Batch analysis results")
    total: int = Field(..., description="Total URLs processed")


class UserDecisionRequest(BaseModel):
    scan_id: Optional[str] = None
    url: Optional[str] = None
    decision: str = Field(..., description="User decision, e.g. PROCEED, CANCEL")
    timestamp: Optional[str] = None


class UserDecisionResponse(BaseModel):
    status: str = "recorded"
    scan_id: Optional[str] = None
    decision: Optional[str] = None
    created_at: Optional[str] = None


class ScanHistoryItem(BaseModel):
    scan_id: str
    url: str
    verdict: str
    action: str
    risk_score: int
    reasons: List[str] = Field(default_factory=list)
    timestamp: str


class ScanHistoryResponse(BaseModel):
    scans: List[ScanHistoryItem] = Field(default_factory=list)
    total: int = 0
