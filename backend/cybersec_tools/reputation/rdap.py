import os
import socket
import time
import json
import threading
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Tuple

try:
    import whois as python_whois
except ImportError:
    python_whois = None

from cyber_analysis.models import AnalyzerResult, SecuritySignal, SecuritySeverity
from cybersec_tools.resilience import get_circuit_breaker, retry_with_backoff
from ml_model.feature_extractor import decompose_domain


def _parse_datetime_utc(value: Any) -> Optional[datetime]:
    """Normalize ISO strings or python-whois datetime/list values into aware UTC datetimes."""
    if value is None:
        return None
    if isinstance(value, list):
        candidates = [_parse_datetime_utc(item) for item in value]
        valid = [dt for dt in candidates if dt is not None]
        return min(valid) if valid else None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, str):
        clean = value.strip()
        if not clean:
            return None
        try:
            dt = datetime.fromisoformat(clean.replace("Z", "+00:00"))
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except Exception:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    return datetime.strptime(clean[:19], fmt).replace(tzinfo=timezone.utc)
                except Exception:
                    continue
    return None


def _extract_vcard_field(entity: Dict[str, Any], field_names: Tuple[str, ...]) -> Optional[str]:
    vcard = entity.get("vcardArray", [])
    if len(vcard) > 1 and isinstance(vcard[1], list):
        for name in field_names:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == name:
                    val = item[3]
                    if isinstance(val, list):
                        val = " ".join(str(x).strip() for x in val if x)
                    if val and str(val).strip():
                        return str(val).strip()
    return None


class RDAPClient:
    """Resilient client for querying ICANN RDAP with python-whois fallback
    on the tldextract-derived registered_domain (eTLD+1) for domain age,
    creation date, registrar, and registrant organization.
    """

    def __init__(self, timeout: Optional[float] = None, cache_ttl_seconds: float = 600.0):
        self.timeout = (
            float(timeout)
            if timeout is not None
            else float(os.getenv("AEGIS_EXTERNAL_API_TIMEOUT", "3.0"))
        )
        self.base_url = "https://rdap.org/domain"
        self.cache_ttl_seconds = cache_ttl_seconds
        self._domain_cache: Dict[str, Tuple[float, AnalyzerResult]] = {}
        self._cache_lock = threading.Lock()
        self.breaker = get_circuit_breaker("rdap", failure_threshold=4, recovery_timeout_seconds=30.0)

    def _extract_domain(self, url_or_domain: str) -> str:
        """Extract registrable eTLD+1 domain cleanly using tldextract."""
        return decompose_domain(url_or_domain).get("registered_domain", "")

    def _query_whois(self, registered_domain: str) -> Dict[str, Any]:
        """Fallback lookup via python-whois when RDAP lacks fields or returns 404."""
        if python_whois is None:
            return {}
        try:
            w = python_whois.whois(registered_domain)
            if not w:
                return {}
            creation_dt = _parse_datetime_utc(getattr(w, "creation_date", None))
            expiration_dt = _parse_datetime_utc(getattr(w, "expiration_date", None))
            registrar = getattr(w, "registrar", None)
            if isinstance(registrar, list):
                registrar = next((str(r).strip() for r in registrar if r), None)
            registrant_org = (
                getattr(w, "org", None)
                or getattr(w, "organization", None)
                or getattr(w, "name", None)
            )
            if isinstance(registrant_org, list):
                registrant_org = next((str(o).strip() for o in registrant_org if o), None)
            if registrant_org and "redacted" in str(registrant_org).lower():
                registrant_org = None

            age_days: Optional[int] = None
            if creation_dt is not None:
                age_days = max(0, (datetime.now(timezone.utc) - creation_dt).days)

            return {
                "registered": bool(creation_dt or registrar or registrant_org or getattr(w, "domain_name", None)),
                "registration_date": creation_dt.isoformat() if creation_dt else None,
                "expiration_date": expiration_dt.isoformat() if expiration_dt else None,
                "domain_age_days": age_days,
                "registrar": str(registrar).strip() if registrar else None,
                "registrant_org": str(registrant_org).strip() if registrant_org else None,
            }
        except Exception:
            return {}

    def lookup_domain(self, url_or_domain: str) -> AnalyzerResult:
        start_time = time.perf_counter()
        decomp = decompose_domain(url_or_domain)
        domain = decomp.get("registered_domain", "")

        if not domain or "." not in domain:
            return AnalyzerResult(
                available=False,
                status="not_applicable",
                data={"domain": domain, "reason": "No valid registered domain extracted"},
                execution_time_ms=0.0,
            )

        # Return cached root-domain RDAP/WHOIS record if still fresh
        now_mono = time.monotonic()
        with self._cache_lock:
            cached_entry = self._domain_cache.get(domain)
            if cached_entry and (now_mono - cached_entry[0]) < self.cache_ttl_seconds:
                return cached_entry[1]

        endpoint = f"{self.base_url}/{domain}"
        req = urllib.request.Request(
            endpoint,
            headers={
                "User-Agent": "Aegis-Security-Engine/1.0",
                "Accept": "application/json",
            },
            method="GET",
        )

        signals: List[SecuritySignal] = []
        reg_date_str: Optional[str] = None
        exp_date_str: Optional[str] = None
        domain_age_days: Optional[int] = None
        registrar_name: Optional[str] = None
        registrant_org: Optional[str] = None
        privacy_redacted = False
        registered = False
        status_codes: List[str] = []
        nameservers: List[str] = []
        rdap_error: Optional[str] = None
        whois_used = False

        rdap_degraded_status: Optional[str] = None
        if not self.breaker.allow_request():
            rdap_error = "RDAP circuit breaker open"
            rdap_degraded_status = "DEGRADED / CIRCUIT_OPEN"
        else:
            def _fetch_rdap():
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8", errors="replace"))

            try:
                data = retry_with_backoff(_fetch_rdap, max_retries=1, base_delay_seconds=0.2)
                self.breaker.record_success()
                registered = True

                events = {}
                for ev in data.get("events", []):
                    action = ev.get("eventAction", "")
                    date_str = ev.get("eventDate", "")
                    if action and date_str:
                        events[action] = date_str

                reg_date_str = events.get("registration") or events.get("created")
                exp_date_str = events.get("expiration")
                reg_dt = _parse_datetime_utc(reg_date_str)
                if reg_dt is not None:
                    domain_age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)

                entities = data.get("entities", [])
                registrant_roles = [r for ent in entities for r in ent.get("roles", [])]
                privacy_redacted = "registrant" not in registrant_roles

                for ent in entities:
                    roles = ent.get("roles", [])
                    if "registrar" in roles and not registrar_name:
                        registrar_name = _extract_vcard_field(ent, ("fn", "org"))
                    if any(role in roles for role in ("registrant", "administrative")) and not registrant_org:
                        candidate_org = _extract_vcard_field(ent, ("org", "fn"))
                        if candidate_org and "redacted" not in candidate_org.lower():
                            registrant_org = candidate_org

                status_codes = data.get("status", [])
                nameservers = [
                    ns.get("ldhName")
                    for ns in data.get("nameservers", [])
                    if isinstance(ns, dict) and ns.get("ldhName")
                ]

            except urllib.error.HTTPError as e:
                if e.code == 404:
                    self.breaker.record_success()
                    rdap_error = "RDAP HTTP 404"
                else:
                    self.breaker.record_failure()
                    rdap_error = f"RDAP HTTP {e.code}"
                    if e.code == 429:
                        rdap_degraded_status = "DEGRADED / RATE_LIMITED"
            except (socket.timeout, TimeoutError) as e:
                self.breaker.record_failure()
                rdap_error = f"RDAP timed out: {e}"
                rdap_degraded_status = "DEGRADED / TIMEOUT"
            except urllib.error.URLError as e:
                self.breaker.record_failure()
                rdap_error = f"RDAP lookup failed: {str(e)}"
                if isinstance(e.reason, (socket.timeout, TimeoutError)):
                    rdap_degraded_status = "DEGRADED / TIMEOUT"
            except Exception as e:
                self.breaker.record_failure()
                rdap_error = f"RDAP lookup failed: {str(e)}"

        # Enrich or fall back via python-whois whenever age, registrar, or registrant_org is missing
        if domain_age_days is None or registrar_name is None or registrant_org is None:
            whois_info = self._query_whois(domain)
            if whois_info:
                whois_used = True
                if whois_info.get("registered"):
                    registered = True
                if domain_age_days is None and whois_info.get("domain_age_days") is not None:
                    domain_age_days = whois_info["domain_age_days"]
                if not reg_date_str and whois_info.get("registration_date"):
                    reg_date_str = whois_info["registration_date"]
                if not exp_date_str and whois_info.get("expiration_date"):
                    exp_date_str = whois_info["expiration_date"]
                if not registrar_name and whois_info.get("registrar"):
                    registrar_name = whois_info["registrar"]
                if not registrant_org and whois_info.get("registrant_org"):
                    registrant_org = whois_info["registrant_org"]
                    privacy_redacted = False

        is_established_domain = bool(domain_age_days is not None and domain_age_days > 365)

        if domain_age_days is not None and domain_age_days < 14:
            signals.append(
                SecuritySignal(
                    source="rdap",
                    type="newly_registered_domain",
                    severity=SecuritySeverity.HIGH,
                    description=f"Domain '{domain}' was registered only {domain_age_days} days ago",
                    data={"domain_age_days": domain_age_days, "registration_date": reg_date_str},
                )
            )
        elif domain_age_days is not None and domain_age_days < 60:
            signals.append(
                SecuritySignal(
                    source="rdap",
                    type="young_domain",
                    severity=SecuritySeverity.LOW,
                    description=f"Domain '{domain}' is young ({domain_age_days} days old)",
                    data={"domain_age_days": domain_age_days},
                )
            )
        elif is_established_domain:
            signals.append(
                SecuritySignal(
                    source="rdap",
                    type="established_domain_age",
                    severity=SecuritySeverity.INFO,
                    description=f"Registered root domain '{domain}' is established ({domain_age_days} days old)",
                    data={
                        "domain": domain,
                        "domain_age_days": domain_age_days,
                        "registrar": registrar_name,
                        "registrant_org": registrant_org,
                    },
                )
            )

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        available = bool(registered or domain_age_days is not None or registrar_name or registrant_org)
        if available:
            status = "success"
        elif rdap_degraded_status:
            status = rdap_degraded_status
        elif rdap_error == "RDAP HTTP 404":
            status = "not_found"
        else:
            status = "error"

        res = AnalyzerResult(
            available=available,
            status=status,
            data={
                "domain": domain,
                "registered_domain": domain,
                "full_hostname": decomp.get("full_hostname"),
                "subdomain": decomp.get("subdomain"),
                "suffix": decomp.get("suffix"),
                "registered": registered,
                "registration_date": reg_date_str,
                "expiration_date": exp_date_str,
                "domain_age_days": domain_age_days,
                "is_established_domain": is_established_domain,
                "registrar": registrar_name,
                "registrant_org": registrant_org,
                "privacy_redacted": privacy_redacted,
                "whois_fallback_used": whois_used,
                "status_codes": status_codes,
                "nameservers": nameservers,
            },
            signals=signals,
            errors=[rdap_error] if (rdap_error and not available) else [],
            execution_time_ms=elapsed_ms,
        )

        if available:
            with self._cache_lock:
                if len(self._domain_cache) >= 512:
                    self._domain_cache.clear()
                self._domain_cache[domain] = (time.monotonic(), res)

        return res

