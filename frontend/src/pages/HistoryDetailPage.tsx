import React, { useEffect, useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { apiClient, ApiError } from '../services/api-client';
import type { AnalyzeResponse } from '../types/api';
import { VerdictCard } from '../components/verdict/VerdictCard';
import { ThreatReport } from '../components/evidence/ThreatReport';
import { ErrorBoundary } from '../components/common/ErrorBoundary';
import { ArrowLeft, Loader2, AlertCircle } from 'lucide-react';

export const HistoryDetailPage: React.FC = () => {
  const { scanId } = useParams<{ scanId: string }>();
  const navigate = useNavigate();
  const [scan, setScan] = useState<AnalyzeResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;

    const fetchDetail = async () => {
      setLoading(true);
      setErrorMessage(null);
      try {
        const result = await apiClient.getHistoryScan(scanId);
        setScan(result);
      } catch (err) {
        try {
          const fallback = await apiClient.getVerdict(scanId);
          setScan(fallback);
        } catch {
          if (err instanceof ApiError) {
            setErrorMessage(err.message);
          } else {
            setErrorMessage('Unable to load scan record from backend.');
          }
        }
      } finally {
        setLoading(false);
      }
    };

    fetchDetail();
  }, [scanId]);

  return (
    <div className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-8 py-2 sm:py-3 flex flex-col justify-center">
      <div className="mb-2">
        <Link
          to="/history"
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 hover:text-black transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Scan History</span>
        </Link>
      </div>

      {loading && (
        <div className="py-16 flex flex-col items-center justify-center text-slate-400">
          <Loader2 className="w-8 h-8 animate-spin text-black mb-3" />
          <p className="text-sm font-medium text-slate-700">Loading scan verification report...</p>
        </div>
      )}

      {!loading && errorMessage && (
        <div className="max-w-lg mx-auto p-6 rounded-2xl border border-black bg-white/85 backdrop-blur-md text-center">
          <AlertCircle className="w-8 h-8 text-black mx-auto mb-2" />
          <h2 className="text-base font-bold text-black">Scan Record Not Found</h2>
          <p className="text-xs text-slate-700 mt-1">{errorMessage}</p>
        </div>
      )}

      {!loading && scan && (
        <div className="w-full grid grid-cols-1 lg:grid-cols-12 gap-4 lg:gap-5 items-stretch">
          <div className="lg:col-span-6 flex">
            <ErrorBoundary fallbackTitle="Verdict Card Fallback">
              <VerdictCard
                verdict={scan.verdict}
                action={scan.action}
                riskScore={scan.risk_score}
                reason={scan.reason}
                reasons={scan.reasons}
                decisionDetails={scan.decision_details}
                confidenceLevel={scan.confidence_level}
                evidenceCompleteness={scan.evidence_completeness}
                url={scan.url || scan.original_url || ''}
                scanId={scan.scan_id}
                timestamp={scan.timestamp || scan.created_at}
                aiExplanation={scan.ai_explanation}
                onReset={() => navigate('/')}
              />
            </ErrorBoundary>
          </div>

          <div className="lg:col-span-6 flex">
            <ErrorBoundary fallbackTitle="Threat Dossier Fallback">
              <ThreatReport
                checks={scan.checks}
                domainImpersonation={scan.domain_impersonation}
                aiExplanation={scan.ai_explanation}
                normalizedUrl={scan.normalized_url || scan.url || scan.original_url}
              />
            </ErrorBoundary>
          </div>
        </div>
      )}
    </div>
  );
};
