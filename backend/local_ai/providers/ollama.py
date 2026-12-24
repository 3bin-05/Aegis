import json
import socket
import threading
import urllib.request
import urllib.error
from typing import List, Dict, Any, Optional

from cybersec_tools.resilience import get_circuit_breaker, retry_with_backoff
from local_ai.exceptions import AIProviderError, AITimeoutError, AIModelNotFoundError
from .base import LocalAIProvider

# Bound concurrent Ollama calls to protect 6 GB VRAM GPUs during SERP/Gmail batches
_OLLAMA_GPU_SEMAPHORE = threading.Semaphore(2)

DOMAIN_VERDICT_JSON_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["safe", "suspicious", "malicious"],
        },
        "confidence": {
            "type": "number",
            "minimum": 0.0,
            "maximum": 1.0,
        },
        "verified_entity": {"type": "string"},
        "reason": {"type": "string"},
        "impersonation_detected": {"type": "boolean"},
        "impersonated_brand": {"type": "string"},
        "official_domain": {"type": "string"},
        "impersonation_technique": {
            "type": "string",
            "enum": ["none", "typosquatting", "homoglyph", "subdomain_spoofing", "combo_squatting"],
        },
    },
    "required": [
        "verdict",
        "confidence",
        "verified_entity",
        "reason",
        "impersonation_detected",
        "impersonated_brand",
        "official_domain",
        "impersonation_technique",
    ],
    "additionalProperties": False,
}


class OllamaProvider(LocalAIProvider):
    """Model-agnostic adapter for local Ollama server chat/instruction interface."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        default_model: str = "qwen3:4b-instruct",
    ):
        self.base_url = base_url.rstrip("/")
        self.default_model = default_model
        self.breaker = get_circuit_breaker("ollama", failure_threshold=4, recovery_timeout_seconds=30.0)

    @property
    def name(self) -> str:
        return "ollama"

    def health_check(self) -> bool:
        """Ping local Ollama server to check if online and reachable."""
        try:
            req = urllib.request.Request(
                f"{self.base_url}/api/tags",
                headers={"User-Agent": "AegisBackend/1.0"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                return resp.status == 200
        except Exception:
            return False

    def is_model_available(self, model_name: str) -> bool:
        """Check whether the specified model is installed in the local Ollama instance."""
        target = model_name.strip().lower()
        if not target:
            return False

        try:
            req = urllib.request.Request(
                f"{self.base_url}/api/tags",
                headers={"User-Agent": "AegisBackend/1.0"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status != 200:
                    return False
                data = json.loads(resp.read().decode("utf-8"))
                installed_models = [
                    m.get("name", "").lower() for m in data.get("models", [])
                ]

                # Match exact name, latest tag, or base model name prefix
                for installed in installed_models:
                    if target == installed:
                        return True
                    if target + ":latest" == installed:
                        return True
                    if installed.startswith(target + ":"):
                        return True
                    if target.split(":")[0] == installed.split(":")[0]:
                        return True
                return False
        except Exception:
            return False

    def warm_up(self, model_override: Optional[str] = None) -> bool:
        """Send a tiny warm-up request to pin the model in VRAM (keep_alive=-1)."""
        target_model = model_override or self.default_model
        payload = {
            "model": target_model,
            "messages": [{"role": "user", "content": "ok"}],
            "format": "json",
            "think": False,
            "stream": False,
            "keep_alive": -1,
            "options": {"num_predict": 1, "num_ctx": 2048, "temperature": 0},
        }
        try:
            req = urllib.request.Request(
                f"{self.base_url}/api/chat",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "AegisBackend/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status == 200
        except Exception:
            return False

    def generate(
        self,
        messages: List[Dict[str, str]],
        *,
        temperature: float = 0.0,
        max_tokens: int = 300,
        timeout: float = 8.0,
        model_override: Optional[str] = None,
        num_ctx: int = 2048,
        keep_alive: int = -1,
    ) -> str:
        """Send a fresh stateless [system, user] turn to local Ollama /api/chat
        enforcing explicit JSON Schema output with zero conversation history bleed."""
        if not self.breaker.allow_request():
            raise AIProviderError("Ollama circuit breaker open — fast-failing to deterministic verdict")

        target_model = model_override or self.default_model
        # Enforce strictly stateless single-turn message list ([system, user] only)
        stateless_messages = [
            {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
            for m in messages[-2:]
        ]

        payload = {
            "model": target_model,
            "messages": stateless_messages,
            "format": DOMAIN_VERDICT_JSON_SCHEMA,
            "think": False,
            "stream": False,
            "keep_alive": keep_alive,
            "options": {
                "temperature": temperature,
                "num_ctx": max(4096, int(num_ctx)),
                "num_predict": max_tokens,
            },
        }

        json_data = json.dumps(payload).encode("utf-8")

        def _invoke_ollama() -> str:
            req = urllib.request.Request(
                f"{self.base_url}/api/chat",
                data=json_data,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "AegisBackend/1.0",
                },
                method="POST",
            )
            with _OLLAMA_GPU_SEMAPHORE:
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    if response.status != 200:
                        raise AIProviderError(
                            f"Ollama API returned HTTP status {response.status}"
                        )
                    resp_bytes = response.read()
                    resp_json = json.loads(resp_bytes.decode("utf-8"))

                    msg_data = resp_json.get("message", {})
                    content = msg_data.get("content", "").strip()
                    if not content:
                        raise AIProviderError("Ollama API returned empty content string")
                    return content

        try:
            result_content = retry_with_backoff(
                _invoke_ollama,
                max_retries=1,
                base_delay_seconds=0.25,
                retryable_http_codes=(429, 503),
            )
            self.breaker.record_success()
            return result_content

        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise AIModelNotFoundError(
                    f"Configured model '{target_model}' not found in Ollama runtime"
                ) from e
            self.breaker.record_failure()
            raise AIProviderError(
                f"Ollama HTTP error {e.code}: {e.reason}"
            ) from e
        except (socket.timeout, TimeoutError) as e:
            self.breaker.record_failure()
            raise AITimeoutError(
                f"Ollama API request timed out after {timeout}s"
            ) from e
        except urllib.error.URLError as e:
            self.breaker.record_failure()
            if isinstance(e.reason, (socket.timeout, TimeoutError)):
                raise AITimeoutError(
                    f"Ollama API request timed out after {timeout}s"
                ) from e
            raise AIProviderError(
                f"Failed to connect to Ollama at {self.base_url}: {str(e.reason)}"
            ) from e
        except Exception as e:
            if isinstance(e, (AITimeoutError, AIModelNotFoundError, AIProviderError)):
                raise
            self.breaker.record_failure()
            raise AIProviderError(
                f"Unexpected Ollama provider error: {str(e)}"
            ) from e
