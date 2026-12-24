"""Shared resilience primitives: circuit breakers and exponential-backoff retries."""

import random
import socket
import threading
import time
import urllib.error
from typing import Callable, Dict, Any, Tuple, TypeVar

T = TypeVar("T")


class CircuitBreakerOpenError(RuntimeError):
    """Raised when a circuit breaker is open and fast-fails requests."""


class CircuitBreaker:
    """Thread-safe three-state circuit breaker (closed -> open -> half_open)."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = 4,
        recovery_timeout_seconds: float = 30.0,
    ):
        self.name = name
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_seconds = max(1.0, float(recovery_timeout_seconds))
        self._lock = threading.Lock()
        self._failure_count = 0
        self._opened_at: float | None = None
        self._state = "closed"

    @property
    def state(self) -> str:
        with self._lock:
            self._evaluate_half_open_locked()
            return self._state

    def _evaluate_half_open_locked(self) -> None:
        if self._state == "open" and self._opened_at is not None:
            if (time.monotonic() - self._opened_at) >= self.recovery_timeout_seconds:
                self._state = "half_open"

    def allow_request(self) -> bool:
        with self._lock:
            self._evaluate_half_open_locked()
            return self._state in ("closed", "half_open")

    def record_success(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._opened_at = None
            self._state = "closed"

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            if self._state == "half_open" or self._failure_count >= self.failure_threshold:
                self._state = "open"
                self._opened_at = time.monotonic()

    def reset(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._opened_at = None
            self._state = "closed"

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self._evaluate_half_open_locked()
            return {
                "name": self.name,
                "state": self._state,
                "failure_count": self._failure_count,
                "failure_threshold": self.failure_threshold,
            }


_REGISTRY_LOCK = threading.Lock()
_BREAKERS: Dict[str, CircuitBreaker] = {}


def get_circuit_breaker(
    name: str,
    failure_threshold: int = 4,
    recovery_timeout_seconds: float = 30.0,
) -> CircuitBreaker:
    with _REGISTRY_LOCK:
        if name not in _BREAKERS:
            _BREAKERS[name] = CircuitBreaker(
                name=name,
                failure_threshold=failure_threshold,
                recovery_timeout_seconds=recovery_timeout_seconds,
            )
        return _BREAKERS[name]


def reset_all_circuit_breakers() -> None:
    with _REGISTRY_LOCK:
        for breaker in _BREAKERS.values():
            breaker.reset()


def get_all_circuit_breaker_states() -> Dict[str, Dict[str, Any]]:
    with _REGISTRY_LOCK:
        return {name: breaker.snapshot() for name, breaker in _BREAKERS.items()}


def retry_with_backoff(
    fn: Callable[[], T],
    *,
    max_retries: int = 1,
    base_delay_seconds: float = 0.2,
    retryable_http_codes: Tuple[int, ...] = (429, 502, 503, 504),
) -> T:
    """Execute `fn` with bounded exponential backoff retries on transient HTTP 429/503 or timeouts."""
    last_exc: BaseException | None = None
    attempts = max(1, max_retries + 1)

    for attempt in range(attempts):
        try:
            return fn()
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in retryable_http_codes or attempt >= attempts - 1:
                raise
        except (socket.timeout, TimeoutError) as exc:
            last_exc = exc
            if attempt >= attempts - 1:
                raise
        except urllib.error.URLError as exc:
            last_exc = exc
            is_timeout = isinstance(exc.reason, (socket.timeout, TimeoutError))
            if not is_timeout or attempt >= attempts - 1:
                raise

        delay = base_delay_seconds * (2 ** attempt) + random.uniform(0.0, 0.08)
        time.sleep(delay)

    assert last_exc is not None
    raise last_exc
