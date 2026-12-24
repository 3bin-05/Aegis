export type Verdict = 'SAFE' | 'SUSPICIOUS' | 'CRITICAL' | 'MALICIOUS' | 'INSUFFICIENT_EVIDENCE' | 'INCONCLUSIVE';
export type PolicyAction = 'ALLOW' | 'WARN' | 'BLOCK';
export type ScanStatus = 'pending' | 'completed' | 'partial' | 'failed';

export type NavigationState =
  | 'PENDING'
  | 'ANALYZING'
  | 'SAFE'
  | 'SUSPICIOUS'
  | 'MALICIOUS'
  | 'AUTHORIZED'
  | 'BLOCKED'
  | 'EXPIRED'
  | 'FAILED';

export interface VerificationRecord {
  navId: string;
  tabId: number;
  originalUrl: string;
  normalizedUrl: string;
  destinationHost: string;
  registeredDomain: string;
  allowedDomains?: string[];
  state: NavigationState;
  verdict?: Verdict;
  action?: PolicyAction;
  createdAt: number;
  authorizedAt?: number;
  expiresAt: number;
  consumed: boolean;
}

export interface AnalyzeResponse {
  scan_id?: string;
  url: string;
  requested_url?: string;
  domain_key?: string;
  normalized_url?: string;
  status: ScanStatus;
  classification?: Verdict;
  verdict: Verdict;
  risk_score?: number | null;
  action: PolicyAction;
  reason?: string;
  reasons?: string[];
  cached?: boolean;
  analysis_time_ms?: number;
  error?: string;
  checks?: {
    ml?: {
      status?: string;
      prediction?: string;
      confidence?: number;
      phishing_probability?: number;
    };
    google_safe_browsing?: {
      status?: string;
      threat_detected?: boolean;
      threat_type?: string | null;
    };
    virustotal?: {
      status?: string;
      malicious?: number;
      suspicious?: number;
      reason?: string | null;
    };
    rdap?: {
      status?: string;
      domain?: string;
      registered?: boolean;
      domain_age_days?: number | null;
      registrar?: string | null;
    };
    domain_shield?: {
      status?: string;
      is_lookalike?: boolean;
      matched_brand?: string | null;
      official_domain?: string | null;
      similarity_score?: number | null;
    };
    [key: string]: unknown;
  };
  domain_impersonation?: {
    possible_match?: string | null;
    matched_brand?: string | null;
    official_domain?: string | null;
    official_target_domain?: string | null;
    similarity?: number | null;
    similarity_score?: number | null;
    is_lookalike?: boolean;
  };
  ai_explanation?: {
    risk_level?: string;
    summary?: string;
    reasons?: Array<{
      title: string;
      explanation: string;
      source: string;
      severity?: string;
    }>;
    anomalies?: Array<{
      title: string;
      explanation: string;
      source?: string;
    }>;
    domain_history?: {
      status?: string;
      explanation?: string;
    };
    organization_verification?: {
      status?: string;
      explanation?: string;
    };
    similar_sites?: string[];
    recommendation?: string;
    [key: string]: unknown;
  };
  timestamp?: string;
  created_at?: string;
  scanned_at?: string;
  scannedAt?: string;
}

export interface BatchItemResult extends AnalyzeResponse {}

export interface BatchAnalyzeResponse {
  results: BatchItemResult[];
  total: number;
}

export interface NavigationApprovalToken {
  attemptId: string;
  tabId: number;
  url: string;
  normalizedUrl: string;
  timestamp: number;
  expiresAt: number;
}

export type ExtensionMessageType =
  | 'ANALYZE_URL'
  | 'BATCH_ANALYZE'
  | 'CHECK_APPROVAL'
  | 'CONSUME_APPROVAL'
  | 'REGISTER_APPROVAL'
  | 'AUTHORIZE_NAVIGATION'
  | 'GET_NAVIGATION_STATE'
  | 'SET_NAVIGATION_STATE'
  | 'CANCEL_NAVIGATION'
  | 'RECORD_DECISION'
  | 'GET_CONFIG'
  | 'SET_CONFIG'
  | 'HEALTH_CHECK';

export interface ExtensionMessage<T = unknown> {
  type: ExtensionMessageType;
  payload: T;
}

export interface AnalyzeUrlPayload {
  url: string;
  attemptId?: string;
  navId?: string;
  tabId?: number;
  source?: 'chrome_extension' | 'search_guard' | 'gmail_guard' | 'dashboard';
}

export interface CheckApprovalPayload {
  tabId: number;
  url: string;
  attemptId?: string;
  navId?: string;
}

export interface AuthorizeNavigationPayload {
  navId: string;
  tabId?: number;
  url: string;
  verdict: Verdict | 'SUSPICIOUS_PROCEED';
  navigateNow?: boolean;
  allowedUrls?: string[];
}

export interface RecordDecisionPayload {
  scan_id?: string;
  url: string;
  decision: 'proceed' | 'cancel';
}
