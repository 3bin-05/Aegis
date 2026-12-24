import os
import time
import json
import socket
import urllib.request
import urllib.error
from typing import Dict, Any, List, Optional

from cybersec_tools.resilience import get_circuit_breaker, retry_with_backoff


class GoogleSafeBrowsingClient:
    """Resilient client for Google Safe Browsing API v4 URL threat verification with
    strict timeout, exponential backoff on 429/503, and circuit-breaker isolation."""

    def __init__(self, api_key: Optional[str] = None, timeout: Optional[float] = None):
        self.api_key = api_key if api_key is not None else os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
        self.timeout = (
            float(timeout)
            if timeout is not None
            else float(os.getenv("AEGIS_EXTERNAL_API_TIMEOUT", "3.0"))
        )
        self.endpoint_template = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"
        self.breaker = get_circuit_breaker("safe_browsing", failure_threshold=4, recovery_timeout_seconds=30.0)

    def _degraded(self, status: str, elapsed_ms: float, error: str = "") -> Dict[str, Any]:
        res: Dict[str, Any] = {
            "available": False,
            "status": status,
            "is_threat": False,
            "matches": [],
            "threat_types": [],
            "latency_ms": elapsed_ms,
        }
        if error:
            res["error"] = error
        return res

    def lookup_url(self, url: str) -> Dict[str, Any]:
        """Query Google Safe Browsing v4 threat feed for malware, social engineering, and harmful software."""
        if not self.api_key:
            return {
                "available": False,
                "status": "missing_api_key",
                "is_threat": False,
                "matches": [],
                "threat_types": [],
            }

        if not self.breaker.allow_request():
            return self._degraded("DEGRADED / CIRCUIT_OPEN", 0.0, "Safe Browsing circuit breaker open")

        start_time = time.perf_counter()
        endpoint = self.endpoint_template.format(key=self.api_key)

        payload = {
            "client": {
                "clientId": "aegis-cyber-engine",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url.strip()}],
            },
        }
        raw_body = json.dumps(payload).encode("utf-8")

        def _do_request() -> Dict[str, Any]:
            req = urllib.request.Request(
                endpoint,
                data=raw_body,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "Aegis-Phishing-Engine/1.0",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))

        try:
            body = retry_with_backoff(_do_request, max_retries=1, base_delay_seconds=0.2)
            self.breaker.record_success()

            matches: List[Dict[str, Any]] = body.get("matches", [])
            threat_types = list({m.get("threatType") for m in matches if m.get("threatType")})
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

            return {
                "available": True,
                "status": "success",
                "is_threat": len(matches) > 0,
                "matches": matches,
                "threat_types": threat_types,
                "latency_ms": elapsed_ms,
            }

        except urllib.error.HTTPError as e:
            self.breaker.record_failure()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            status_label = "DEGRADED / RATE_LIMITED" if e.code == 429 else f"http_error_{e.code}"
            return self._degraded(status_label, elapsed_ms, str(e))
        except (socket.timeout, TimeoutError) as e:
            self.breaker.record_failure()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return self._degraded("DEGRADED / TIMEOUT", elapsed_ms, f"Safe Browsing timeout: {e}")
        except urllib.error.URLError as e:
            self.breaker.record_failure()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            if isinstance(e.reason, (socket.timeout, TimeoutError)):
                return self._degraded("DEGRADED / TIMEOUT", elapsed_ms, f"Safe Browsing timeout: {e.reason}")
            return self._degraded("DEGRADED / UNAVAILABLE", elapsed_ms, str(e))
        except Exception as e:
            self.breaker.record_failure()
            elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
            return self._degraded("lookup_error", elapsed_ms, str(e))
