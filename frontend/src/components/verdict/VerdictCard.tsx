import React, { useState, useEffect } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  HelpCircle,
  Copy,
  Check,
  ExternalLink,
  RefreshCw,
  ArrowLeft,
  Sparkles,
} from 'lucide-react';
import type { Verdict, PolicyAction, AIExplanation, DecisionDetails } from '../../types/api';

interface VerdictCardProps {
  verdict: Verdict;
  action: PolicyAction;
  riskScore?: number | null;
  reason?: string;
  reasons?: string[];
  decisionDetails?: DecisionDetails;
  confidenceLevel?: string;
  evidenceCompleteness?: number | null;
  url: string;
  navigationUrl?: string;
  scanId?: string;
  timestamp?: string;
  aiExplanation?: AIExplanation | null;
  onReset?: () => void;
  onProceedAtOwnRisk?: () => void;
  isExtensionContext?: boolean;
}

export const VerdictCard: React.FC<VerdictCardProps> = ({
  verdict: rawVerdict,
  action,
  riskScore,
  reason,
  reasons,
  decisionDetails,
  confidenceLevel,
  evidenceCompleteness,
  url,
  navigationUrl,
  scanId,
  timestamp,
  aiExplanation,
  onReset,
  onProceedAtOwnRisk,
  isExtensionContext = false,
}) => {
  const targetUrl = navigationUrl || url;
  const [copied, setCopied] = useState(false);
  const [countdown, setCountdown] = useState<number>(3);
  const [redirectPaused, setRedirectPaused] = useState<boolean>(false);

  // Normalize verdict based on AI risk level or server verdict
  const effectiveRisk = (aiExplanation?.risk_level || '').toLowerCase();
  let normalizedVerdict: 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | 'INCONCLUSIVE';

  if (effectiveRisk === 'malicious' || rawVerdict === 'MALICIOUS' || rawVerdict === 'CRITICAL') {
    normalizedVerdict = 'MALICIOUS';
  } else if (effectiveRisk === 'suspicious' || rawVerdict === 'SUSPICIOUS') {
    normalizedVerdict = 'SUSPICIOUS';
  } else if (effectiveRisk === 'safe' || rawVerdict === 'SAFE') {
    normalizedVerdict = 'SAFE';
  } else {
    normalizedVerdict = 'INCONCLUSIVE';
  }

  const displayTitle = rawVerdict === 'CRITICAL' ? 'MALICIOUS' : normalizedVerdict;

  // Auto-redirect timer for SAFE results (Req 15.7.A)
  useEffect(() => {
    if (normalizedVerdict !== 'SAFE' || redirectPaused || !targetUrl || !isExtensionContext) return;

    if (countdown <= 0) {
      try {
        sessionStorage.setItem(`aegis_authorized_${encodeURIComponent(targetUrl)}`, 'true');
      } catch {
        // storage disabled or sandboxed
      }
      window.location.href = targetUrl;
      return;
    }

    const timer = setInterval(() => {
      setCountdown((prev) => prev - 1);
    }, 1000);

    return () => clearInterval(timer);
  }, [normalizedVerdict, countdown, redirectPaused, targetUrl, isExtensionContext]);

  const handleCopy = () => {
    if (!targetUrl) return;
    navigator.clipboard.writeText(targetUrl);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleGoBack = () => {
    if (window.history.length > 1) {
      window.history.back();
    } else if (onReset) {
      onReset();
    } else {
      window.location.href = '/';
    }
  };

  const handleAuthorizeProceed = () => {
    if (onProceedAtOwnRisk) {
      onProceedAtOwnRisk();
    } else if (targetUrl) {
      try {
        sessionStorage.setItem(`aegis_authorized_${encodeURIComponent(targetUrl)}`, 'true');
      } catch {
        // ignore
      }
      window.location.href = targetUrl;
    }
  };

  // Monochrome high-contrast styling matching reference result layout
  const getVerdictTheme = () => {
    switch (normalizedVerdict) {
      case 'SAFE':
        return {
          title: displayTitle,
          icon: CheckCircle2,
          iconBg: 'bg-white text-black border-[1.5px] border-black',
          containerClass: 'bg-white/75 backdrop-blur-md border-[1.5px] border-black text-black',
          pillBg: 'bg-white text-black border border-black',
          summaryFallback: 'Low phishing probability from the ML model.',
          defaultReasons: [
            'The domain has an established registration history.',
            'No significant threat intelligence matches were identified.',
          ],
        };
      case 'SUSPICIOUS':
        return {
          title: displayTitle,
          icon: AlertTriangle,
          iconBg: 'bg-white text-black border-[1.5px] border-dashed border-black',
          containerClass: 'bg-white/75 backdrop-blur-md border-[1.5px] border-dashed border-black text-black',
          pillBg: 'bg-white text-black border border-dashed border-black',
          summaryFallback:
            'AEGIS has identified suspicious indicators that suggest potential phishing or unverified domain credibility.',
          defaultReasons: [
            'The domain has limited verifiable registration history.',
            'Technical anomaly analysis identified unusual URL characteristics.',
          ],
        };
      case 'MALICIOUS':
        return {
          title: displayTitle,
          icon: ShieldAlert,
          iconBg: 'bg-black text-white border-[1.5px] border-black',
          containerClass: 'bg-white/80 backdrop-blur-md border-[1.5px] border-black text-black',
          pillBg: 'bg-black text-white border border-black',
          summaryFallback:
            'AEGIS has determined that this website presents active malicious risks, phishing signatures, or deceptive impersonation.',
          defaultReasons: [
            'Multiple threat intelligence findings support a malicious classification.',
            'Technical anomalies support the active threat assessment.',
          ],
        };
      case 'INCONCLUSIVE':
      default:
        return {
          title: rawVerdict === 'INSUFFICIENT_EVIDENCE' ? 'INSUFFICIENT EVIDENCE' : 'INCONCLUSIVE',
          icon: HelpCircle,
          iconBg: 'bg-white text-slate-800 border-[1.5px] border-slate-700',
          containerClass: 'bg-white/75 backdrop-blur-md border-[1.5px] border-slate-800 text-slate-900',
          pillBg: 'bg-slate-100 text-slate-900 border border-slate-400',
          summaryFallback:
            'AEGIS could not gather sufficient verifiable data to confirm safety. Conservative security policy applies.',
          defaultReasons: [
            'Essential domain registration information was unavailable or obscured.',
            'Safe verification could not be completed within the analysis deadline.',
          ],
        };
    }
  };

  const theme = getVerdictTheme();
  const Icon = theme.icon;

  const summaryText = aiExplanation?.summary || decisionDetails?.summary || reason || theme.summaryFallback;
  const supportingFactors = decisionDetails?.supporting_factors || [];
  const benignFactors = decisionDetails?.benign_factors || [];
  const rawReasonsList = reasons || [];
  const aiReasons = aiExplanation?.reasons && aiExplanation.reasons.length > 0 ? aiExplanation.reasons : null;

  const hasRealFactors = supportingFactors.length > 0 || benignFactors.length > 0;
  const hasRawReasons = rawReasonsList.length > 0;

  // Merge factors into a compact display list to keep card height strictly viewport-safe
  const displayReasons: Array<{ text: string; key: string }> = hasRealFactors
    ? [
        ...supportingFactors.map((text, idx) => ({ text, key: `sup-${idx}` })),
        ...benignFactors.map((text, idx) => ({ text, key: `ben-${idx}` })),
      ]
    : hasRawReasons
    ? rawReasonsList.map((text, idx) => ({ text, key: `raw-${idx}` }))
    : aiReasons
    ? aiReasons.map((r, idx) => ({
        text: r.title ? `${r.title}: ${r.explanation}` : r.explanation,
        key: `ai-${idx}`,
      }))
    : theme.defaultReasons.map((text, idx) => ({ text, key: `def-${idx}` }));

  return (
    <div
      className={`w-full h-full rounded-2xl p-4 sm:p-5 shadow-xs transition-all flex flex-col justify-between ${theme.containerClass}`}
      role="region"
      aria-label={`AEGIS AI Security Verdict: ${theme.title}`}
    >
      <div className="flex flex-col min-h-0 flex-1">
        {/* 1. Compact Risk Indicator & Badges Header */}
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className={`w-12 h-12 rounded-xl flex items-center justify-center shrink-0 ${theme.iconBg}`}>
              <Icon className="w-6 h-6 stroke-[2]" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[10px] font-black tracking-wider uppercase ${theme.pillBg}`}
                >
                  {theme.title}
                </span>
                {action && (
                  <span className="text-[10px] font-bold tracking-wider uppercase text-slate-700 px-1">
                    ACTION: {action}
                  </span>
                )}
                {riskScore !== null && riskScore !== undefined && (
                  <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold tracking-wider uppercase bg-[#0B132B] text-white">
                    RISK SCORE: {riskScore}/100
                  </span>
                )}
                {confidenceLevel && (
                  <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wider uppercase bg-white/85 text-slate-800 border border-slate-400">
                    CONFIDENCE: {confidenceLevel}
                  </span>
                )}
                {evidenceCompleteness !== null && evidenceCompleteness !== undefined && (
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-bold tracking-wider uppercase bg-white/85 text-slate-700 border border-slate-300">
                    EVIDENCE: {Math.round(evidenceCompleteness * 100)}%
                  </span>
                )}
              </div>
              <h1 className="text-2xl font-black tracking-tight mt-1 text-black leading-none font-sans">
                {theme.title}
              </h1>
            </div>
          </div>

          {normalizedVerdict === 'SAFE' && isExtensionContext && !redirectPaused && (
            <div className="flex items-center gap-2 bg-white border border-black px-2.5 py-1 rounded-lg text-[10px] font-semibold text-black shrink-0">
              <span>Redirecting in {countdown}s</span>
              <button
                type="button"
                onClick={() => setRedirectPaused(true)}
                className="underline font-bold hover:opacity-75"
              >
                Pause
              </button>
            </div>
          )}
        </div>

        {/* 2. Target URL */}
        <div className="mt-3.5 px-3.5 py-2.5 bg-white/80 rounded-xl border border-slate-300/90 flex items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-bold text-slate-500 uppercase tracking-wider shrink-0 text-[10px]">
              TARGET URL:
            </span>
            <span className="font-mono text-slate-900 truncate select-all font-medium" title={targetUrl}>
              {targetUrl || 'URL pending verification'}
            </span>
          </div>
          {url && (
            <button
              type="button"
              onClick={handleCopy}
              className="flex items-center gap-1 text-slate-700 hover:text-black font-semibold shrink-0 transition-colors text-[11px]"
              title="Copy URL"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          )}
        </div>

        {/* 3. Decision Engine Summary */}
        <div className="mt-3 px-4 py-3 rounded-xl bg-white/80 border border-slate-300/90">
          <div className="flex items-center gap-1.5 text-[10px] font-bold text-slate-700 uppercase tracking-wider mb-1">
            <Sparkles className="w-3.5 h-3.5 text-slate-800" />
            <span>{aiExplanation?.summary ? 'AI Security Assessment Summary' : 'AEGIS Decision Engine Summary'}</span>
          </div>
          <p
            className="text-sm text-slate-900 font-medium leading-snug line-clamp-3"
            title={summaryText}
          >
            &ldquo;{summaryText}&rdquo;
          </p>
        </div>

        {/* 4. Key Reasons & Corroborating Evidence */}
        <div className="mt-3 flex-1 min-h-0 flex flex-col">
          <h2 className="text-[10px] font-bold text-slate-700 uppercase tracking-wider mb-1.5 shrink-0">
            Key Reasons &amp; Corroborating Evidence:
          </h2>

          <div className="space-y-1.5 overflow-y-auto max-h-[128px] pr-0.5">
            {displayReasons.map((item) => (
              <div
                key={item.key}
                className="px-3 py-2 rounded-lg bg-white/80 border border-slate-300/90 flex items-start gap-2 text-xs"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-black mt-1.5 shrink-0" />
                <p className="text-slate-800 leading-snug font-medium">{item.text}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 5. Action Buttons & Compact Metadata Footer */}
      <div className="mt-3.5 shrink-0">
        <div className="flex flex-wrap items-center gap-2.5">
          {normalizedVerdict === 'SAFE' && (
            <>
              <a
                href={targetUrl}
                onClick={() => {
                  try {
                    sessionStorage.setItem(`aegis_authorized_${encodeURIComponent(targetUrl)}`, 'true');
                  } catch {}
                }}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-[#0B132B] hover:bg-black text-white text-xs font-bold shadow-xs transition-colors"
              >
                <span>Continue to Website</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </a>

              {onReset && (
                <button
                  type="button"
                  onClick={onReset}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-white/90 border border-slate-400 text-slate-800 hover:bg-white text-xs font-semibold transition-colors"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>New Scan</span>
                </button>
              )}
            </>
          )}

          {normalizedVerdict === 'SUSPICIOUS' && (
            <>
              <button
                type="button"
                onClick={handleGoBack}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-[#0B132B] hover:bg-black text-white text-xs font-bold shadow-xs transition-colors"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Go Back to Safety</span>
              </button>

              <button
                type="button"
                onClick={handleAuthorizeProceed}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-white border border-dashed border-black text-black hover:bg-slate-50 text-xs font-bold transition-colors"
              >
                <span>Proceed at Your Own Risk</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </button>

              {onReset && (
                <button
                  type="button"
                  onClick={onReset}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-white/90 border border-slate-400 text-slate-800 hover:bg-white text-xs font-semibold transition-colors ml-auto"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>New Scan</span>
                </button>
              )}
            </>
          )}

          {normalizedVerdict === 'MALICIOUS' && (
            <div className="flex flex-wrap items-center justify-between gap-2 w-full">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleGoBack}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-black hover:bg-neutral-800 text-white text-xs font-bold shadow-xs transition-colors"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Go Back to Safety</span>
                </button>
                {onReset && (
                  <button
                    type="button"
                    onClick={onReset}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-white/90 border border-slate-400 text-slate-800 hover:bg-white text-xs font-semibold transition-colors"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>New Scan</span>
                  </button>
                )}
              </div>
              <span className="text-[10px] font-bold uppercase tracking-wider text-white bg-black px-2.5 py-1 rounded-lg">
                Blocked by AEGIS
              </span>
            </div>
          )}

          {normalizedVerdict === 'INCONCLUSIVE' && (
            <>
              <button
                type="button"
                onClick={handleGoBack}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-[#0B132B] hover:bg-black text-white text-xs font-bold shadow-xs transition-colors"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Go Back to Safety</span>
              </button>

              {onReset && (
                <button
                  type="button"
                  onClick={onReset}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-white/90 border border-slate-400 text-slate-800 hover:bg-white text-xs font-semibold transition-colors"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Retry Scan</span>
                </button>
              )}
            </>
          )}
        </div>

        {(scanId || timestamp) && (
          <div className="mt-3 pt-2.5 flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-500 border-t border-black/10">
            {scanId && <span>Scan ID: {scanId}</span>}
            {timestamp && <span>Analyzed: {new Date(timestamp).toLocaleString()}</span>}
          </div>
        )}
      </div>
    </div>
  );
};
