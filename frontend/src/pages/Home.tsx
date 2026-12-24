import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { UrlInput } from '../components/scanner/UrlInput';
import Loader from '@/components/ui/loader';
import { VerdictCard } from '../components/verdict/VerdictCard';
import { ThreatReport } from '../components/evidence/ThreatReport';
import { ErrorBoundary } from '../components/common/ErrorBoundary';
import { FeatureCardsBar } from '../components/home/FeatureCardsBar';
import { apiClient, ApiError } from '../services/api-client';
import type { AnalyzeResponse } from '../types/api';
import { AlertCircle, RefreshCw, Settings as SettingsIcon } from 'lucide-react';
import { Link } from 'react-router-dom';

export const Home: React.FC = () => {
  const [searchParams] = useSearchParams();
  const urlParam = searchParams.get('url');
  const navIdParam = searchParams.get('nav_id');
  const tabIdParam = searchParams.get('tab_id');

  const [currentUrl, setCurrentUrl] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [scanResult, setScanResult] = useState<AnalyzeResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isNetworkError, setIsNetworkError] = useState<boolean>(false);

  const sendExtensionAuthorization = (
    url: string,
    verdict: string,
    allowedUrls: string[] = []
  ): Promise<boolean> => {
    if (!navIdParam) return Promise.resolve(false);
    const tabId = tabIdParam ? parseInt(tabIdParam, 10) : undefined;
    const payload = {
      navId: navIdParam,
      tabId,
      url,
      verdict,
      navigateNow: false,
      allowedUrls,
    };

    const isBridgeActive =
      document.documentElement.getAttribute('data-aegis-extension-active') === 'true';

    if (isBridgeActive) {
      return new Promise<boolean>((resolve) => {
        const requestId = `req_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
        const timer = window.setTimeout(() => {
          window.removeEventListener('message', onAck);
          resolve(false);
        }, 450);

        const onAck = (event: MessageEvent) => {
          if (
            event.source === window &&
            event.data?.source === 'AEGIS_EXTENSION' &&
            event.data?.requestId === requestId
          ) {
            window.clearTimeout(timer);
            window.removeEventListener('message', onAck);
            resolve(Boolean(event.data?.response?.success));
          }
        };

        window.addEventListener('message', onAck);
        window.postMessage(
          {
            source: 'AEGIS_FRONTEND',
            type: 'AUTHORIZE_NAVIGATION',
            requestId,
            payload,
          },
          '*'
        );
      });
    }

    // Fallback when content-script bridge attribute is unavailable
    return new Promise<boolean>((resolve) => {
      try {
        if ((window as any).chrome?.runtime?.sendMessage) {
          (window as any).chrome.runtime.sendMessage(
            { type: 'AUTHORIZE_NAVIGATION', payload },
            () => resolve(true)
          );
          return;
        }
      } catch {
        // ignore
      }
      resolve(false);
    });
  };

  const handleScan = async (url: string) => {
    setCurrentUrl(url);
    setIsLoading(true);
    setScanResult(null);
    setErrorMessage(null);
    setIsNetworkError(false);

    try {
      const response = await apiClient.analyzeUrl(url, 'dashboard');

      // Wait for extension authorization ACK before rendering VerdictCard / starting countdown
      // so the service worker holds an active approval prior to redirect resume.
      const effectiveVerdict = (response.ai_explanation?.risk_level || response.verdict || '').toUpperCase();
      if (effectiveVerdict === 'SAFE' || response.verdict === 'SAFE') {
        const extraAllowed: string[] = [];
        const redir = response.checks?.redirects;
        if (redir?.resolved_destination) extraAllowed.push(redir.resolved_destination);
        if (redir?.final_url) extraAllowed.push(redir.final_url);
        if (Array.isArray(redir?.redirect_chain)) extraAllowed.push(...redir.redirect_chain);
        await sendExtensionAuthorization(url, 'SAFE', extraAllowed);
      }

      setScanResult(response);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMessage(err.message);
        setIsNetworkError(err.isNetworkError);
      } else {
        setErrorMessage('An unexpected error occurred while communicating with the analysis service.');
      }
    } finally {
      setIsLoading(false);
    }
  };

  // Auto-scan on mount if intercepted URL is present in query parameters
  useEffect(() => {
    if (urlParam && urlParam !== currentUrl && !scanResult && !isLoading) {
      handleScan(urlParam);
    }
  }, [urlParam]);

  const handleReset = () => {
    setScanResult(null);
    setErrorMessage(null);
    setIsNetworkError(false);
  };

  const handleProceedAtOwnRisk = async () => {
    if (!currentUrl) return;
    const extraAllowed: string[] = [];
    const redir = scanResult?.checks?.redirects;
    if (redir?.resolved_destination) extraAllowed.push(redir.resolved_destination);
    if (redir?.final_url) extraAllowed.push(redir.final_url);
    await sendExtensionAuthorization(currentUrl, 'SUSPICIOUS_PROCEED', extraAllowed);
    window.location.href = currentUrl;
  };

  const isResultView = Boolean(scanResult && !isLoading);

  return (
    <div
      className={`relative flex-1 flex flex-col items-center justify-center px-4 sm:px-8 overflow-hidden ${
        isResultView ? 'py-2 sm:py-3' : 'py-1 my-auto'
      }`}
    >
      <div
        className={`relative z-10 w-full mx-auto flex flex-col items-center ${
          isResultView ? 'max-w-7xl' : 'max-w-4xl'
        }`}
      >
        {/* Hero Section strictly matching user image */}
        {!scanResult && !isLoading && (
          <div className="text-center mb-2.5 sm:mb-3 max-w-2xl flex flex-col items-center">
            {/* Centered Large Gothic Shield Emblem */}
            <img
              src="/aegis-gothic-shield-emblem.png"
              alt="AEGIS Gothic Shield Emblem"
              className="w-32 h-32 sm:w-40 sm:h-40 md:w-44 md:h-44 object-contain mx-auto select-none drop-shadow-sm mb-2 sm:mb-2.5"
              draggable={false}
            />

            {/* Headline with wide tracking */}
            <h1
              className="text-[11px] sm:text-xs md:text-[13px] font-bold text-black uppercase tracking-[0.45em] sm:tracking-[0.55em] text-center select-none font-sans"
              style={{ letterSpacing: '0.45em' }}
            >
              BROWSE WITH CONFIDENCE
            </h1>
          </div>
        )}

        {/* URL Input Form */}
        {!scanResult && !isLoading && (
          <div className="w-full flex flex-col items-center">
            <UrlInput onScan={handleScan} isLoading={isLoading} />
            <FeatureCardsBar />
          </div>
        )}

        {/* Scan in Progress State */}
        {isLoading && (
          <Loader
            title="Aegis is checking"
            subtitle={currentUrl ? `Inspecting ${currentUrl}` : 'Verifying URL across security engines...'}
            size="md"
          />
        )}

        {/* Scan Result State — Side-by-Side Single Viewport Layout */}
        {scanResult && !isLoading && (
          <div className="w-full grid grid-cols-1 lg:grid-cols-12 gap-4 lg:gap-5 items-stretch animate-fadeIn">
            <div className="lg:col-span-6 flex">
              <ErrorBoundary fallbackTitle="Verdict Card Fallback">
                <VerdictCard
                  verdict={scanResult.verdict}
                  action={scanResult.action}
                  riskScore={scanResult.risk_score}
                  reason={scanResult.reason}
                  reasons={scanResult.reasons}
                  decisionDetails={scanResult.decision_details}
                  confidenceLevel={scanResult.confidence_level}
                  evidenceCompleteness={scanResult.evidence_completeness}
                  url={scanResult.url}
                  navigationUrl={currentUrl || scanResult.url}
                  scanId={scanResult.scan_id}
                  timestamp={scanResult.timestamp}
                  aiExplanation={scanResult.ai_explanation}
                  onReset={handleReset}
                  onProceedAtOwnRisk={handleProceedAtOwnRisk}
                  isExtensionContext={Boolean(navIdParam || urlParam)}
                />
              </ErrorBoundary>
            </div>

            <div className="lg:col-span-6 flex">
              <ErrorBoundary fallbackTitle="Threat Dossier Fallback">
                <ThreatReport
                  checks={scanResult.checks}
                  domainImpersonation={scanResult.domain_impersonation}
                  aiExplanation={scanResult.ai_explanation}
                  normalizedUrl={scanResult.normalized_url || scanResult.url}
                />
              </ErrorBoundary>
            </div>
          </div>
        )}

        {/* Error / Offline Backend State (Honest, strictly no mock data) */}
        {errorMessage && !isLoading && (
          <div className="w-full max-w-2xl mx-auto mt-6 p-6 rounded-2xl border border-amber-300 bg-white/90 backdrop-blur-md shadow-sm">
            <div className="flex items-start gap-3">
              <AlertCircle className="w-5 h-5 text-amber-700 shrink-0 mt-0.5" />
              <div className="flex-1">
                <h2 className="text-sm font-bold text-amber-900">
                  {isNetworkError ? 'Backend Connection Required' : 'Analysis Service Error'}
                </h2>
                <p className="text-xs text-amber-800 mt-1 leading-relaxed">
                  {errorMessage}
                </p>

                {isNetworkError && (
                  <p className="text-xs text-amber-700 mt-2 font-mono bg-amber-50/70 p-2.5 rounded-lg border border-amber-200">
                    Backend Base URL: <strong>{apiClient.getBaseUrl()}</strong>
                    <br />
                    Ensure the AEGIS backend server is started, or update the API endpoint in Settings.
                  </p>
                )}

                <div className="mt-4 flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => handleScan(currentUrl)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-black hover:bg-neutral-800 text-white text-xs font-semibold shadow-xs transition-colors"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Retry Request</span>
                  </button>

                  <Link
                    to="/settings"
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-semibold shadow-xs transition-colors"
                  >
                    <SettingsIcon className="w-3.5 h-3.5" />
                    <span>Configure Backend URL</span>
                  </Link>

                  <button
                    type="button"
                    onClick={handleReset}
                    className="text-xs text-slate-600 hover:text-slate-900 font-medium ml-auto"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
