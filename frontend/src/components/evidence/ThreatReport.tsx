import React, { useState } from 'react';
import {
  Sparkles,
  AlertTriangle,
  ExternalLink,
  Info,
  Calendar,
  Building,
  Activity,
  Cpu,
  Globe,
  ShieldCheck,
  SearchCheck,
} from 'lucide-react';
import type {
  AnalyzeChecks,
  DomainShieldCheck,
  AIExplanation,
} from '../../types/api';
import { ErrorBoundary } from '../common/ErrorBoundary';

interface ThreatReportProps {
  checks?: AnalyzeChecks;
  domainImpersonation?: DomainShieldCheck;
  aiExplanation?: AIExplanation | null;
  normalizedUrl?: string;
}

const formatSafeDate = (raw: unknown): string => {
  if (!raw || typeof raw !== 'string') return 'N/A';
  const dt = new Date(raw);
  if (Number.isNaN(dt.getTime())) return 'Unavailable';
  return dt.toLocaleDateString();
};

const toPct = (val: unknown): string => {
  if (typeof val !== 'number' || !Number.isFinite(val)) return 'N/A';
  const normalized = val > 1 ? Math.min(100, val) : Math.max(0, val * 100);
  return `${normalized.toFixed(1)}%`;
};

export const ThreatReport: React.FC<ThreatReportProps> = ({
  checks,
  domainImpersonation: rootDomainImpersonation,
  aiExplanation,
  normalizedUrl,
}) => {
  const [activeTab, setActiveTab] = useState<'overview' | 'details'>('overview');

  // Extract DomainShield from root or checks
  const dsCheck = rootDomainImpersonation || checks?.domain_shield;
  const isLookalike =
    dsCheck?.is_lookalike ||
    dsCheck?.impersonation_detected ||
    dsCheck?.details?.impersonation_detected ||
    false;

  const matchedBrand =
    dsCheck?.matched_brand ||
    dsCheck?.details?.matched_brand ||
    dsCheck?.possible_match ||
    null;

  const officialDomain =
    dsCheck?.official_domain ||
    dsCheck?.official_target_domain ||
    dsCheck?.details?.official_domain ||
    dsCheck?.details?.official_target_domain ||
    null;

  const similarityScore =
    dsCheck?.similarity_score ??
    dsCheck?.details?.similarity_score ??
    (dsCheck?.similarity !== undefined && dsCheck.similarity !== null
      ? dsCheck.similarity > 1
        ? dsCheck.similarity
        : dsCheck.similarity * 100
      : null);

  const techniques =
    dsCheck?.details?.techniques_triggered ||
    dsCheck?.detection_techniques ||
    [];

  // Extract ML Check — keep Phishing Probability strictly separate from Benign/Model Confidence
  const ml = checks?.ml;
  const mlPrediction = ml?.prediction || ml?.details?.prediction;
  const rawPhishingProb = ml?.phishing_probability ?? ml?.details?.phishing_probability;
  const mlConfidenceRaw = ml?.confidence ?? ml?.details?.confidence;
  const mlPhishingProb =
    typeof rawPhishingProb === 'number' && Number.isFinite(rawPhishingProb)
      ? rawPhishingProb
      : undefined;
  const mlModelConfidence =
    typeof mlConfidenceRaw === 'number' && Number.isFinite(mlConfidenceRaw)
      ? mlConfidenceRaw
      : mlPhishingProb !== undefined
      ? mlPhishingProb < 0.5
        ? 1 - mlPhishingProb
        : mlPhishingProb
      : undefined;
  const mlModel = ml?.model_name || ml?.details?.model_name || ml?.model_version || 'XGBoost V6 Classifier';
  const mlFeatures = ml?.features_used || ml?.details?.features_used || 51;

  // Extract Google Safe Browsing
  const gsb = checks?.google_safe_browsing;
  const gsbDetected = gsb?.threat_detected ?? gsb?.details?.threat_detected;

  // Extract RDAP
  const rdap = checks?.rdap;
  const rdapDomain = rdap?.domain || rdap?.details?.domain;
  const rdapRegistered = rdap?.registered ?? rdap?.details?.registered;
  const rdapRegistrar = rdap?.registrar || rdap?.details?.registrar;
  const rdapAgeDays = rdap?.domain_age_days ?? rdap?.details?.domain_age_days;
  const rdapCreation = rdap?.creation_date || rdap?.registration_date || rdap?.details?.creation_date;

  // Extract VirusTotal
  const vt = checks?.virustotal;
  const vtMalicious = vt?.malicious ?? vt?.details?.malicious;
  const vtReason = vt?.reason || vt?.details?.reason;

  // Redirect / shortener resolved destination
  const resolvedDest =
    checks?.redirects?.resolved_destination ||
    (checks?.redirects?.final_url &&
    checks.redirects.final_url !== normalizedUrl
      ? checks.redirects.final_url
      : undefined);

  // AI anomalies & links
  const anomalies = aiExplanation?.anomalies || [];
  const similarSites = aiExplanation?.similar_sites || [];
  const domainHistory = aiExplanation?.domain_history;
  const orgVerification = aiExplanation?.organization_verification;
  const hasExtendedDetails =
    anomalies.length > 0 || similarSites.length > 0 || Boolean(domainHistory) || Boolean(orgVerification);

  const formatDomainAge = (days: number | null | undefined): string => {
    if (days === null || days === undefined) return 'Unknown / Unverified';
    if (days === 0) return 'Registered Today';
    if (days < 30) return `${days} days (Newly Registered)`;
    if (days < 365) return `${Math.floor(days / 30)} months (${days} days)`;
    const years = (days / 365).toFixed(1);
    return `${years} years (${days.toLocaleString()} days)`;
  };

  return (
    <div className="w-full h-full rounded-2xl border border-slate-300/80 bg-white/65 backdrop-blur-md shadow-xs p-4 sm:p-5 flex flex-col">
      {/* Header */}
      <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-200/80 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          <Sparkles className="w-4 h-4 text-slate-900 shrink-0" />
          <h2 className="text-sm font-bold text-slate-900 tracking-tight truncate">
            Security Intelligence &amp; Multi-Engine Threat Dossier
          </h2>
        </div>

        {hasExtendedDetails && (
          <div className="flex items-center gap-1 bg-slate-100 p-0.5 rounded-lg border border-slate-200 shrink-0">
            <button
              type="button"
              onClick={() => setActiveTab('overview')}
              className={`px-2 py-0.5 rounded text-[10px] font-bold transition-colors ${
                activeTab === 'overview'
                  ? 'bg-black text-white'
                  : 'text-slate-600 hover:text-black'
              }`}
            >
              Engines
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('details')}
              className={`px-2 py-0.5 rounded text-[10px] font-bold transition-colors ${
                activeTab === 'details'
                  ? 'bg-black text-white'
                  : 'text-slate-600 hover:text-black'
              }`}
            >
              AI Intel
            </button>
          </div>
        )}
      </div>

      {/* Analyzed Host */}
      {(normalizedUrl || resolvedDest) && (
        <div
          className="mt-2.5 text-[11px] font-mono text-slate-500 truncate shrink-0"
          title={resolvedDest ? `${normalizedUrl || ''} → ${resolvedDest}` : normalizedUrl}
        >
          {resolvedDest ? (
            <>
              Resolved Destination:{' '}
              <span className="text-slate-800 font-semibold">{resolvedDest}</span>
            </>
          ) : (
            <>
              Analyzed Host:{' '}
              <span className="text-slate-800 font-semibold">{normalizedUrl}</span>
            </>
          )}
        </div>
      )}

      {activeTab === 'overview' ? (
        <div className="mt-2.5 flex-1 min-h-0 flex flex-col gap-3">
          {/* 1. DomainShield Full-Width Banner */}
          {isLookalike && matchedBrand ? (
            <div className="p-3 rounded-xl border-[1.5px] border-black bg-black text-white shadow-xs shrink-0">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <AlertTriangle className="w-4 h-4 text-white shrink-0" />
                  <p className="text-xs truncate">
                    <strong>Brand Impersonation Threat:</strong> Mimics{' '}
                    <strong>{matchedBrand}</strong>
                    {similarityScore !== null ? ` (${Math.round(similarityScore)}% match)` : ''}
                  </p>
                </div>
                {officialDomain ? (
                  <a
                    href={`https://${officialDomain}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[10px] font-mono font-bold bg-white text-black px-2 py-0.5 rounded shrink-0 hover:opacity-90"
                  >
                    <span>{officialDomain}</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </a>
                ) : (
                  <span className="text-[10px] font-mono font-bold uppercase px-2 py-0.5 bg-white text-black rounded shrink-0">
                    Impersonation
                  </span>
                )}
              </div>
              {techniques.length > 0 && (
                <div className="mt-1 text-[10px] text-neutral-300 font-mono truncate">
                  Technique: {techniques.join(', ')}
                </div>
              )}
            </div>
          ) : (
            <div className="px-3.5 py-2.5 rounded-xl bg-white/90 border border-black shadow-xs flex items-center justify-between gap-3 text-xs shrink-0">
              <div className="flex items-center gap-2.5 min-w-0">
                <ShieldCheck className="w-4 h-4 text-black shrink-0" />
                <div className="leading-snug text-slate-800">
                  <span className="font-bold text-black">DomainShield Brand Verification:</span>{' '}
                  <span className="text-slate-700">
                    No brand impersonation, homoglyphs, or lookalikes detected.
                  </span>
                </div>
              </div>
              <span className="text-[10px] font-mono font-bold uppercase px-2.5 py-0.5 bg-slate-200/90 text-slate-900 rounded shrink-0 whitespace-nowrap">
                Verified Clean
              </span>
            </div>
          )}

          {/* 2. 2x2 Telemetry Cards Grid — each engine isolated inside an ErrorBoundary */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 flex-1">
            {/* Neural ML Classifier Card */}
            <ErrorBoundary compact fallbackTitle="ML Telemetry Unavailable">
              <div className="p-3.5 rounded-xl bg-white/85 border border-slate-300/80 flex flex-col justify-between h-full">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="flex items-center gap-1.5 font-bold text-slate-900 text-xs">
                    <Cpu className="w-3.5 h-3.5 text-slate-800 shrink-0" />
                    <span>Neural ML Classifier</span>
                  </div>
                  <span
                    className={`text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded shrink-0 ${
                      mlPrediction === 'phishing' || mlPrediction === 'malicious'
                        ? 'bg-black text-white'
                        : 'bg-slate-200/90 text-slate-900'
                    }`}
                  >
                    {mlPrediction || 'Evaluated'}
                  </span>
                </div>

                <div className="space-y-1 text-[11px]">
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500">Phishing Probability:</span>
                    <span className="font-mono font-bold text-slate-900 text-right">
                      {toPct(mlPhishingProb)}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500">Model Confidence:</span>
                    <span className="font-mono font-semibold text-slate-800 text-right">
                      {toPct(mlModelConfidence)}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Model Engine:</span>
                    <span className="font-mono font-semibold text-slate-800 text-right truncate" title={String(mlModel)}>
                      {mlModel || 'N/A'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Analyzed Features:</span>
                    <span className="font-mono font-semibold text-slate-800 text-right">
                      {mlFeatures ?? 'N/A'} URL heuristics
                    </span>
                  </div>
                </div>
              </div>
            </ErrorBoundary>

            {/* Google Safe Browsing Card */}
            <ErrorBoundary compact fallbackTitle="Safe Browsing Unavailable">
              <div className="p-3.5 rounded-xl bg-white/85 border border-slate-300/80 flex flex-col justify-between h-full">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="flex items-center gap-1.5 font-bold text-slate-900 text-xs">
                    <SearchCheck className="w-3.5 h-3.5 text-slate-800 shrink-0" />
                    <span>Google Safe Browsing</span>
                  </div>
                  <span
                    className={`text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded shrink-0 ${
                      gsbDetected
                        ? 'bg-black text-white'
                        : String(gsb?.status || '').startsWith('DEGRADED')
                        ? 'bg-white border border-dashed border-black text-black'
                        : 'bg-slate-200/90 text-slate-900'
                    }`}
                  >
                    {gsbDetected
                      ? 'Threat Listed'
                      : String(gsb?.status || '').startsWith('DEGRADED')
                      ? String(gsb?.status)
                      : gsb?.status === 'unavailable' || !gsb
                      ? 'Unavailable'
                      : 'Clean'}
                  </span>
                </div>

                <div className="space-y-1.5 text-[11px]">
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Threat Status:</span>
                    <span className="font-semibold text-slate-900 text-right">
                      {gsbDetected
                        ? 'Known malicious host'
                        : String(gsb?.status || '').startsWith('DEGRADED')
                        ? 'Engine degraded / bypassed'
                        : gsb?.status === 'unavailable' || !gsb
                        ? 'Feed unavailable / not checked'
                        : 'Zero threat matches detected'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Registry Match:</span>
                    <span className="font-mono font-semibold text-slate-800 text-right">
                      {gsb?.details?.match_count ?? gsb?.match_count ?? (gsbDetected ? 1 : 0)} entries
                    </span>
                  </div>
                </div>
              </div>
            </ErrorBoundary>

            {/* RDAP & Domain Intelligence */}
            <ErrorBoundary compact fallbackTitle="RDAP Registry Unavailable">
              <div className="p-3.5 rounded-xl bg-white/85 border border-slate-300/80 flex flex-col justify-between h-full">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="flex items-center gap-1.5 font-bold text-slate-900 text-xs">
                    <Globe className="w-3.5 h-3.5 text-slate-800 shrink-0" />
                    <span>RDAP Domain Registry</span>
                  </div>
                  <span
                    className={`text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded shrink-0 ${
                      rdapRegistered === false
                        ? 'bg-black text-white'
                        : String(rdap?.status || '').startsWith('DEGRADED')
                        ? 'bg-white border border-dashed border-black text-black'
                        : 'bg-slate-200/90 text-slate-900'
                    }`}
                  >
                    {String(rdap?.status || '').startsWith('DEGRADED')
                      ? String(rdap?.status)
                      : rdapRegistered === false
                      ? 'Unregistered'
                      : rdap
                      ? 'Registered'
                      : 'Unavailable'}
                  </span>
                </div>

                <div className="space-y-1 text-[11px]">
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Registry Host:</span>
                    <span className="font-mono font-semibold text-slate-800 text-right truncate">
                      {rdapDomain || 'N/A'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Domain Age:</span>
                    <span className="font-mono font-semibold text-slate-900 text-right">
                      {rdap ? formatDomainAge(rdapAgeDays) : 'Unavailable'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Registrar:</span>
                    <span
                      className="font-mono font-semibold text-slate-800 text-right truncate"
                      title={rdapRegistrar || undefined}
                    >
                      {rdapRegistrar || 'Unavailable'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-500 shrink-0">Registered On:</span>
                    <span className="font-mono font-semibold text-slate-800 text-right">
                      {formatSafeDate(rdapCreation)}
                    </span>
                  </div>
                </div>
              </div>
            </ErrorBoundary>

            {/* VirusTotal Reputation */}
            <ErrorBoundary compact fallbackTitle="VirusTotal Telemetry Unavailable">
              <div className="p-3.5 rounded-xl bg-white/85 border border-slate-300/80 flex flex-col justify-between h-full">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <div className="flex items-center gap-1.5 font-bold text-slate-900 text-xs">
                    <Activity className="w-3.5 h-3.5 text-slate-800 shrink-0" />
                    <span>VirusTotal Reputation</span>
                  </div>
                  <span
                    className={`text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded shrink-0 ${
                      String(vt?.status || '').startsWith('DEGRADED')
                        ? 'bg-white border border-dashed border-black text-black'
                        : 'bg-slate-200/90 text-slate-900'
                    }`}
                  >
                    {vt?.status || 'Unavailable'}
                  </span>
                </div>

                <div className="space-y-1.5 text-[11px]">
                  {typeof vtMalicious === 'number' && Number.isFinite(vtMalicious) ? (
                    <>
                      <div className="flex justify-between gap-2">
                        <span className="text-slate-500 shrink-0">Malicious Flags:</span>
                        <span className="font-mono font-bold text-slate-900 text-right">
                          {vtMalicious} engines flagged
                        </span>
                      </div>
                      <div className="flex justify-between gap-2">
                        <span className="text-slate-500 shrink-0">Clean Vendors:</span>
                        <span className="font-mono font-semibold text-slate-800 text-right">
                          {typeof vt?.harmless === 'number' ? `${vt.harmless} confirmed safe` : 'N/A'}
                        </span>
                      </div>
                    </>
                  ) : vtReason ? (
                    <p className="text-[11px] text-slate-600 leading-snug">{vtReason}</p>
                  ) : (
                    <div className="flex justify-between gap-2">
                      <span className="text-slate-500 shrink-0">Malicious Flags:</span>
                      <span className="font-mono font-medium text-slate-700 text-right">
                        Unavailable
                      </span>
                    </div>
                  )}
                </div>
              </div>
            </ErrorBoundary>
          </div>
        </div>
      ) : (
        /* Compact AI Intel & Anomalies sub-view inside the exact same card height */
        <div className="mt-2.5 flex-1 min-h-0 overflow-y-auto space-y-2.5 pr-1">
          {similarSites.length > 0 && (
            <div className="p-3 rounded-xl bg-white/85 border border-slate-300/80">
              <h3 className="text-[10px] font-bold text-slate-700 uppercase tracking-wider mb-1.5">
                Legitimate Alternative Destinations
              </h3>
              <div className="flex flex-wrap gap-1.5">
                {similarSites.map((site, idx) => (
                  <a
                    key={idx}
                    href={`https://${site}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[11px] font-mono font-semibold px-2.5 py-1 rounded-lg bg-white border border-slate-300 text-black hover:bg-slate-100"
                  >
                    <span>{site}</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                ))}
              </div>
            </div>
          )}

          {anomalies.length > 0 && (
            <div className="p-3 rounded-xl bg-white/85 border border-slate-300/80 space-y-2">
              <div className="flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-slate-800" />
                <h3 className="text-[10px] font-bold text-slate-800 uppercase tracking-wider">
                  Technical Structural Anomalies
                </h3>
              </div>
              {anomalies.map((anom, idx) => (
                <div
                  key={idx}
                  className="p-2.5 rounded-lg bg-slate-50/90 border border-slate-200 text-xs flex items-start gap-2"
                >
                  <Info className="w-3.5 h-3.5 text-slate-600 mt-0.5 shrink-0" />
                  <div className="min-w-0">
                    <strong className="text-slate-900 font-semibold">{anom.title}</strong>
                    <p className="text-slate-700 text-[11px] mt-0.5 leading-snug">{anom.explanation}</p>
                  </div>
                </div>
              ))}
            </div>
          )}

          {(domainHistory || orgVerification) && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
              {domainHistory && (
                <div className="p-3 rounded-xl bg-white/85 border border-slate-300/80">
                  <div className="flex items-center gap-1.5 text-slate-800 font-bold mb-1 text-[11px]">
                    <Calendar className="w-3.5 h-3.5" />
                    <span>Domain History Credibility</span>
                  </div>
                  <p className="text-slate-600 leading-snug text-[11px]">{domainHistory.explanation}</p>
                </div>
              )}

              {orgVerification && (
                <div className="p-3 rounded-xl bg-white/85 border border-slate-300/80">
                  <div className="flex items-center gap-1.5 text-slate-800 font-bold mb-1 text-[11px]">
                    <Building className="w-3.5 h-3.5" />
                    <span>Organizational Legitimacy</span>
                  </div>
                  <p className="text-slate-600 leading-snug text-[11px]">{orgVerification.explanation}</p>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
