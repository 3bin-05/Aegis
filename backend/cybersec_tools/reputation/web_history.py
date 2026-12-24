import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, Optional, List, Callable, Tuple

try:
    from ddgs import DDGS
except ImportError:
    DDGS = None

from cyber_analysis.models import AnalyzerResult, SecuritySignal, SecuritySeverity
from ml_model.feature_extractor import decompose_domain


def _default_ddgs_search(query: str, max_results: int = 4, timeout: float = 5.0) -> List[Dict[str, str]]:
    """Run a single lightweight DuckDuckGo text search and return sanitized snippets."""
    if DDGS is None:
        return []
    hits: List[Dict[str, str]] = []
    with DDGS(timeout=timeout) as ddgs:
        raw_results = list(ddgs.text(query, max_results=max_results) or [])
        for item in raw_results[:max_results]:
            if not isinstance(item, dict):
                continue
            hits.append({
                "title": str(item.get("title", "")).strip()[:200],
                "href": str(item.get("href", item.get("link", ""))).strip()[:300],
                "snippet": str(item.get("body", item.get("snippet", ""))).strip()[:400],
            })
    return hits


class WebHistoryScraper:
    """Dynamic live web search verifier using DuckDuckGo (`ddgs`).
    Never relies on static domain lists; queries root ownership, subdomain usage,
    and active phishing/scam/malware incident reports in real time.
    """

    def __init__(
        self,
        max_results_per_query: int = 3,
        timeout: Optional[float] = None,
        cache_ttl_seconds: float = 600.0,
        search_fn: Optional[Callable[[str, int, float], List[Dict[str, str]]]] = None,
    ):
        import os
        self.max_results_per_query = max_results_per_query
        self.timeout = (
            float(timeout)
            if timeout is not None
            else float(os.getenv("AEGIS_EXTERNAL_API_TIMEOUT", "3.0"))
        )
        self.cache_ttl_seconds = cache_ttl_seconds
        self.search_fn = search_fn or _default_ddgs_search
        self._cache: Dict[str, Tuple[float, AnalyzerResult]] = {}
        self._cache_lock = threading.Lock()

    def _extract_domain(self, url_or_domain: str) -> str:
        """Extract registrable eTLD+1 domain cleanly using tldextract."""
        return decompose_domain(url_or_domain).get("registered_domain", "")

    def lookup_footprint(self, url_or_domain: str) -> AnalyzerResult:
        start_time = time.perf_counter()
        decomp = decompose_domain(url_or_domain)
        full_hostname = decomp.get("full_hostname", "")
        registered_domain = decomp.get("registered_domain", "")
        subdomain = decomp.get("subdomain", "")

        if not registered_domain or "." not in registered_domain:
            return AnalyzerResult(
                available=False,
                status="not_applicable",
                data={
                    "domain": registered_domain,
                    "registered_domain": registered_domain,
                    "full_hostname": full_hostname,
                    "queries": {},
                },
                execution_time_ms=0.0,
            )

        cache_key = f"{full_hostname}|{registered_domain}"
        now_mono = time.monotonic()
        with self._cache_lock:
            cached_entry = self._cache.get(cache_key)
            if cached_entry and (now_mono - cached_entry[0]) < self.cache_ttl_seconds:
                return cached_entry[1]

        targeted_queries = {
            "official_site_or_company": f'"{registered_domain}" official site OR company',
            "hostname_root_relation": f'"{full_hostname}" "{registered_domain}"',
            "phishing_scam_malware": f'"{registered_domain}" phishing OR scam OR malware',
        }

        query_results: Dict[str, List[Dict[str, str]]] = {
            "official_site_or_company": [],
            "hostname_root_relation": [],
            "phishing_scam_malware": [],
        }
        errors: List[str] = []

        with ThreadPoolExecutor(max_workers=3) as executor:
            future_map = {
                executor.submit(
                    self.search_fn,
                    query_str,
                    self.max_results_per_query,
                    self.timeout,
                ): q_name
                for q_name, query_str in targeted_queries.items()
            }
            for future in as_completed(future_map):
                q_name = future_map[future]
                try:
                    query_results[q_name] = future.result() or []
                except Exception as exc:
                    errors.append(f"{q_name} search failed: {str(exc)}")
                    query_results[q_name] = []

        official_hits = query_results["official_site_or_company"]
        relation_hits = query_results["hostname_root_relation"]
        threat_hits = query_results["phishing_scam_malware"]

        signals: List[SecuritySignal] = []
        if official_hits:
            signals.append(
                SecuritySignal(
                    source="web_history",
                    type="live_web_presence",
                    severity=SecuritySeverity.INFO,
                    description=(
                        f"Live web search returned {len(official_hits)} official/company references for "
                        f"'{registered_domain}'"
                    ),
                    data={"registered_domain": registered_domain, "hit_count": len(official_hits)},
                )
            )
        if threat_hits:
            signals.append(
                SecuritySignal(
                    source="web_history",
                    type="web_threat_mentions",
                    severity=SecuritySeverity.LOW,
                    description=(
                        f"Live web search found {len(threat_hits)} security/threat discussions referencing "
                        f"'{registered_domain}' (verify context in snippets)"
                    ),
                    data={"registered_domain": registered_domain, "hit_count": len(threat_hits)},
                )
            )

        any_success = bool(official_hits or relation_hits or threat_hits) or len(errors) < 3
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        is_timeout = any("timeout" in err.lower() or "timed out" in err.lower() for err in errors)
        status_str = "success" if any_success else ("DEGRADED / TIMEOUT" if is_timeout else "DEGRADED / UNAVAILABLE")

        res = AnalyzerResult(
            available=any_success,
            status=status_str,
            data={
                "domain": registered_domain,
                "registered_domain": registered_domain,
                "full_hostname": full_hostname,
                "subdomain": subdomain,
                "search_engine": "duckduckgo",
                "queries_executed": targeted_queries,
                "queries": query_results,
                "official_hits_count": len(official_hits),
                "relation_hits_count": len(relation_hits),
                "threat_hits_count": len(threat_hits),
            },
            signals=signals,
            errors=errors,
            execution_time_ms=elapsed_ms,
        )

        if any_success:
            with self._cache_lock:
                if len(self._cache) >= 512:
                    self._cache.clear()
                self._cache[cache_key] = (time.monotonic(), res)

        return res

