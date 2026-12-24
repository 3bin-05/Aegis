import os
import time
import base64
import json
import socket
import urllib.request
import urllib.error
from typing import Dict, Any, Optional

from cybersec_tools.resilience import get_circuit_breaker, retry_with_backoff


class VirusTotalClient:
    """Resilient client for VirusTotal API v3 URL reputation lookups with
    strict timeout, exponential backoff on 429/503, and circuit-breaker isolation."""

    def __init__(self, api_key: Optional[str] = None, timeout: Optional[float] = None):
        self.api_key = api_key if api_key is not None else os.getenv("VIRUSTOTAL_API_KEY", "")
        self.timeout = (
            float(timeout)
            if timeout is not None
            else float(os.getenv("AEGIS_EXTERNAL_API_TIMEOUT", "3.0"))
        )
        self.base_url = "https://www.virustotal.com/api/v3/urls"
        self.breaker = get_circuit_breaker("virustotal", failure_threshold=4, recovery_timeout_seconds=30.0)

    def get_url_id(self, url: str) -> str:
        """Encode URL into VirusTotal v3 URL identifier (base64 URL-safe without padding)."""
        clean_url = url.strip()
        return base64.urlsafe_b64encode(clean_url.encode("utf-8")).decode("ascii").strip("=")

    def _degraded(self, status: str, elapsed_ms: float, error: str = "") -> Dict[str, Any]:
        res: Dict[str, Any] = {
            "available": False,
            "status": status,
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "is_malicious": False,
            "latency_ms": elapsed_ms,
        }
        if error:
            res["error"] = error
        return res

    def lookup_url(self, url: str) -> Dict[str, Any]:
        """Query VirusTotal API v3 for URL scan statistics and threat intelligence."""
        if not self.api_key:
            return {
                "available": False,
                "status": "missing_api_key",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "is_malicious": False,
            }

        if not self.breaker.allow_request():
            return self._degraded("DEGRADED / CIRCUIT_OPEN", 0.0, "VirusTotal circuit breaker open")

        start_time = time.perf_counter()
        url_id = self.get_url_id(url)
        endpoint = f"{self.base_url}/{url_id}"

        def _do_request() -> Dict[str, Any]:
            req = urllib.request.Request(
                endpoint,
                headers={
                    "x-apikey": self.api_key,
                    "Accept": "application/json",
                    "User-Agent": "Aegis-Phishing-Engine/1.0",
                },
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))

        try:
            payload = retry_with_backoff(_do_request, max_retries=1, base_delay_seconds=0.2)
            self.breaker.record_success()

            attributes = payload.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})

            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))
            undetected = int(stats.get("undetected", 0))
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

            return {
                "available": True,
                "status": "success",
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "total_engines": malicious + suspicious + harmless + undetected,
                "is_malicious": malicious > 0,
                "is_suspicious": suspicious > 0 and malicious == 0,
                "reputation": attributes.get("reputation", 0),
                "tags": attributes.get("tags", []),
                "latency_ms": elapsed_ms,
            }

        except urllib.error.HTTPError as e:
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            if e.code == 404:
                self.breaker.record_success()
                return {
                    "available": True,
                    "status": "not_in_dataset",
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "total_engines": 0,
                    "is_malicious": False,
                    "latency_ms": elapsed_ms,
                }
            self.breaker.record_failure()
            status_label = "DEGRADED / RATE_LIMITED" if e.code == 429 else f"http_error_{e.code}"
            return self._degraded(status_label, elapsed_ms, str(e))
        except (socket.timeout, TimeoutError) as e:
            self.breaker.record_failure()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return self._degraded("DEGRADED / TIMEOUT", elapsed_ms, f"VirusTotal timeout: {e}")
        except urllib.error.URLError as e:
            self.breaker.record_failure()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            if isinstance(e.reason, (socket.timeout, TimeoutError)):
                return self._degraded("DEGRADED / TIMEOUT", elapsed_ms, f"VirusTotal timeout: {e.reason}")
            return self._degraded("DEGRADED / UNAVAILABLE", elapsed_ms, str(e))
        except Exception as e:
            self.breaker.record_failure()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return self._degraded("lookup_error", elapsed_ms, str(e))
