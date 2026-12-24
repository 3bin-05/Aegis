import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional

from ml_model.feature_extractor import decompose_domain
from .models import CyberAnalysisResult, AnalyzerResult, SecuritySignal
from .dns import DNSAnalyzer
from .http import HTTPAnalyzer
from .tls import TLSAnalyzer
from .redirects import RedirectAnalyzer
from .threat_intel import LocalThreatIntelProvider, ThreatIntelProvider
from cybersec_tools.reputation.rdap import RDAPClient
from cybersec_tools.reputation.web_history import WebHistoryScraper


class CyberOrchestrator:
    """Two-phase parallel orchestrator that unwraps redirects/shorteners safely
    before dispatching telemetry analyzers against the resolved destination URL.
    """

    def __init__(
        self,
        dns_analyzer: Optional[DNSAnalyzer] = None,
        http_analyzer: Optional[HTTPAnalyzer] = None,
        tls_analyzer: Optional[TLSAnalyzer] = None,
        redirect_analyzer: Optional[RedirectAnalyzer] = None,
        threat_intel_provider: Optional[ThreatIntelProvider] = None,
        rdap_client: Optional[RDAPClient] = None,
        web_history_scraper: Optional[WebHistoryScraper] = None,
        max_workers: int = 7,
    ):
        self.dns_analyzer = dns_analyzer or DNSAnalyzer()
        self.http_analyzer = http_analyzer or HTTPAnalyzer()
        self.tls_analyzer = tls_analyzer or TLSAnalyzer()
        self.redirect_analyzer = redirect_analyzer or RedirectAnalyzer()
        self.threat_intel_provider = threat_intel_provider or LocalThreatIntelProvider()
        self.rdap_client = rdap_client or RDAPClient()
        self.web_history_scraper = web_history_scraper or WebHistoryScraper()
        self.max_workers = max_workers

    def analyze(self, url: str) -> CyberAnalysisResult:
        start_time = time.perf_counter()

        dns_res = AnalyzerResult()
        http_res = AnalyzerResult()
        tls_res = AnalyzerResult()
        redirect_res = AnalyzerResult()
        threat_intel_res = AnalyzerResult()
        rdap_res = AnalyzerResult()
        web_history_res = AnalyzerResult()

        # Phase 1: SSRF-safe redirect / URL-shortener resolution so all downstream
        # telemetry evaluates the actual final destination rather than just a wrapper host.
        try:
            redirect_res = self.redirect_analyzer.analyze(url)
        except Exception as e:
            redirect_res = AnalyzerResult(
                available=False,
                status="error",
                errors=[f"Analyzer 'redirects' failed unexpectedly: {str(e)}"],
            )

        effective_url = url
        redirect_data = redirect_res.data if isinstance(redirect_res.data, dict) else {}
        final_url = redirect_data.get("final_url")
        has_redirect_danger = any(
            s.type in ("ssrf_redirect_blocked", "redirect_loop_detected")
            for s in (redirect_res.signals or [])
        )

        if (
            final_url
            and isinstance(final_url, str)
            and final_url != url
            and not has_redirect_danger
        ):
            orig_reg = decompose_domain(url).get("registered_domain", "")
            dest_reg = decompose_domain(final_url).get("registered_domain", "")
            if dest_reg and dest_reg != orig_reg:
                effective_url = final_url
                redirect_data["evaluated_destination"] = effective_url

        # Phase 2: Dispatch remaining analyzers against the resolved destination URL
        tasks = {
            "dns": lambda: self.dns_analyzer.analyze(effective_url),
            "http": lambda: self.http_analyzer.analyze(effective_url),
            "tls": lambda: self.tls_analyzer.analyze(effective_url),
            "threat_intel": lambda: self.threat_intel_provider.lookup_url(effective_url),
            "rdap": lambda: self.rdap_client.lookup_domain(effective_url),
            "web_history": lambda: self.web_history_scraper.lookup_footprint(effective_url),
        }

        results: Dict[str, AnalyzerResult] = {}

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_key = {
                executor.submit(func): key for key, func in tasks.items()
            }
            for future in as_completed(future_to_key):
                key = future_to_key[future]
                try:
                    results[key] = future.result()
                except Exception as e:
                    results[key] = AnalyzerResult(
                        available=False,
                        status="error",
                        errors=[f"Analyzer '{key}' failed unexpectedly: {str(e)}"],
                    )

        dns_res = results.get("dns", dns_res)
        http_res = results.get("http", http_res)
        tls_res = results.get("tls", tls_res)
        threat_intel_res = results.get("threat_intel", threat_intel_res)
        rdap_res = results.get("rdap", rdap_res)
        web_history_res = results.get("web_history", web_history_res)

        # Aggregate all emitted security signals
        aggregated_signals: List[SecuritySignal] = []
        for r in (dns_res, http_res, tls_res, redirect_res, threat_intel_res, rdap_res, web_history_res):
            if r and r.signals:
                aggregated_signals.extend(r.signals)

        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

        return CyberAnalysisResult(
            dns=dns_res,
            http=http_res,
            tls=tls_res,
            redirects=redirect_res,
            threat_intel=threat_intel_res,
            rdap=rdap_res,
            web_history=web_history_res,
            signals=aggregated_signals,
            total_time_ms=elapsed_ms,
        )
