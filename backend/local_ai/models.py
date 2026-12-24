from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field, asdict


class AIStatus:
    SUCCESS = "success"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    MODEL_NOT_FOUND = "model_not_found"
    INVALID_RESPONSE = "invalid_response"
    PROVIDER_ERROR = "provider_error"


@dataclass
class AIAnalysisResult:
    """Structured output from Local AI security signal correlation.

    verdict/confidence/verified_entity/reason follow the evidence-grounded
    adjudicator JSON schema while final_verdict/final_score preserve engine & UI compatibility.
    """
    available: bool = False
    status: str = AIStatus.DISABLED
    provider: str = "none"
    model: str = "none"
    verdict: Optional[str] = None          # "safe" | "suspicious" | "malicious"
    confidence: Optional[float] = None     # 0.0 to 1.0
    verified_entity: str = "Unknown"
    reason: str = ""
    summary: str = ""
    risk_assessment: str = ""
    key_findings: List[str] = field(default_factory=list)
    supporting_signals: List[str] = field(default_factory=list)
    conflicting_signals: List[str] = field(default_factory=list)
    uncertainties: List[str] = field(default_factory=list)
    final_verdict: Optional[str] = None   # "SAFE" | "SUSPICIOUS" | "MALICIOUS"
    final_score: Optional[int] = None     # 0-100 risk score judged by LLM
    impersonation_detected: bool = False
    impersonated_brand: Optional[str] = None
    official_domain: Optional[str] = None
    impersonation_technique: Optional[str] = None
    latency_ms: float = 0.0
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AIContext:
    """Controlled, serializable security context passed to Local AI."""
    url: str
    domain_decomposition: Dict[str, Any] = field(default_factory=dict)
    ml_signal: Dict[str, Any] = field(default_factory=dict)
    triggered_features: Dict[str, Any] = field(default_factory=dict)
    risk_score: int = 0
    classification: str = "SAFE"
    dns_signals: Dict[str, Any] = field(default_factory=dict)
    http_signals: Dict[str, Any] = field(default_factory=dict)
    tls_signals: Dict[str, Any] = field(default_factory=dict)
    redirect_signals: Dict[str, Any] = field(default_factory=dict)
    threat_intel_signals: Dict[str, Any] = field(default_factory=dict)
    rdap_signals: Dict[str, Any] = field(default_factory=dict)
    web_history_signals: Dict[str, Any] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
