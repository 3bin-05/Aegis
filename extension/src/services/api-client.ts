import type {
  AnalyzeResponse,
  BatchAnalyzeResponse,
  RecordDecisionPayload,
} from '../types/extension';

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000';
const STORAGE_KEY_API_BASE = 'aegis_api_base_url';

function normalizeVerdict(raw: Record<string, unknown>): AnalyzeResponse['verdict'] {
  const value = String(raw.verdict || raw.classification || 'INSUFFICIENT_EVIDENCE').toUpperCase();
  if (value === 'MALICIOUS') return 'CRITICAL';
  return value as AnalyzeResponse['verdict'];
}

function normalizeAnalyzeResult(
  raw: AnalyzeResponse & { classification?: string; reasons?: string[] }
): AnalyzeResponse {
  const verdict = normalizeVerdict(raw as unknown as Record<string, unknown>);
  const reason = raw.reason || (Array.isArray(raw.reasons) && raw.reasons.length > 0 ? raw.reasons[0] : undefined);
  const scannedAt = raw.scanned_at || raw.scannedAt || raw.created_at || raw.timestamp;
  return {
    ...raw,
    verdict,
    reason,
    scanned_at: scannedAt,
    scannedAt,
  };
}

export class ExtensionApiClient {
  private cachedBaseUrl: string = DEFAULT_API_BASE_URL;

  constructor() {
    this.initBaseUrl();
  }

  private async initBaseUrl(): Promise<void> {
    try {
      const data = await chrome.storage.local.get([STORAGE_KEY_API_BASE]);
      if (data[STORAGE_KEY_API_BASE]) {
        this.cachedBaseUrl = (data[STORAGE_KEY_API_BASE] as string).trim().replace(/\/+$/, '');
      }
    } catch {
      // Fallback to default
    }
  }

  public async getBaseUrl(): Promise<string> {
    try {
      const data = await chrome.storage.local.get([STORAGE_KEY_API_BASE]);
      if (data[STORAGE_KEY_API_BASE]) {
        this.cachedBaseUrl = (data[STORAGE_KEY_API_BASE] as string).trim().replace(/\/+$/, '');
      }
    } catch {
      // Ignore
    }
    return this.cachedBaseUrl;
  }

  public async setBaseUrl(url: string): Promise<void> {
    const trimmed = url.trim().replace(/\/+$/, '') || DEFAULT_API_BASE_URL;
    this.cachedBaseUrl = trimmed;
    await chrome.storage.local.set({ [STORAGE_KEY_API_BASE]: trimmed });
  }

  private async request<T>(endpoint: string, options: RequestInit = {}, timeoutMs = 25000): Promise<T> {
    const baseUrl = await this.getBaseUrl();
    const url = `${baseUrl}${endpoint.startsWith('/') ? endpoint : `/${endpoint}`}`;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(url, {
        ...options,
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          ...(options.headers || {}),
        },
      });

      clearTimeout(timeout);

      if (!response.ok) {
        if (response.status === 429) {
          throw new Error('AEGIS rate limit reached; please retry shortly');
        }
        throw new Error(`AEGIS backend error HTTP ${response.status}: ${response.statusText}`);
      }

      const data = await response.json();
      return data as T;
    } catch (err) {
      clearTimeout(timeout);
      if (err instanceof DOMException && err.name === 'AbortError') {
        throw new Error('Analysis timed out waiting for AEGIS backend');
      }
      if (err instanceof TypeError) {
        throw new Error('AEGIS backend offline or unreachable');
      }
      throw err;
    }
  }

  public async analyzeUrl(
    url: string,
    source: 'chrome_extension' | 'search_guard' | 'gmail_guard' | 'dashboard' = 'chrome_extension'
  ): Promise<AnalyzeResponse> {
    const res = await this.request<AnalyzeResponse & { classification?: string; reasons?: string[] }>('/api/v1/analyze', {
      method: 'POST',
      body: JSON.stringify({ url, source }),
    });
    return normalizeAnalyzeResult(res);
  }

  public async batchAnalyze(
    urls: string[],
    source: 'search_guard' | 'gmail_guard' | 'chrome_extension' = 'search_guard'
  ): Promise<BatchAnalyzeResponse> {
    const CHUNK_SIZE = 25;
    if (urls.length > CHUNK_SIZE) {
      const aggregated: AnalyzeResponse[] = [];
      for (let i = 0; i < urls.length; i += CHUNK_SIZE) {
        const chunk = urls.slice(i, i + CHUNK_SIZE);
        const chunkRes = await this.batchAnalyze(chunk, source);
        if (Array.isArray(chunkRes.results)) {
          aggregated.push(...chunkRes.results);
        }
      }
      return { results: aggregated, total: aggregated.length };
    }

    try {
      const res = await this.request<{
        results?: Array<AnalyzeResponse & { classification?: string; reasons?: string[] }>;
        total?: number;
      }>(
        '/api/v1/analyze-batch',
        {
          method: 'POST',
          body: JSON.stringify({ urls, source }),
        },
        60000
      );
      const items = Array.isArray(res.results) ? res.results.map(normalizeAnalyzeResult) : [];
      return {
        results: items,
        total: typeof res.total === 'number' ? res.total : items.length,
      };
    } catch (batchErr) {
      // Fallback to bounded-concurrency single-URL checks if batch route is unavailable (e.g., 404/405)
      const msg = batchErr instanceof Error ? batchErr.message : '';
      if (!msg.includes('HTTP 404') && !msg.includes('HTTP 405')) {
        throw batchErr;
      }

      const items: AnalyzeResponse[] = [];
      const queue = [...urls];
      const concurrency = Math.min(3, queue.length);

      const workers = Array.from({ length: concurrency }, async () => {
        while (queue.length > 0) {
          const target = queue.shift();
          if (!target) break;
          try {
            const single = await this.analyzeUrl(target, source);
            items.push({ ...single, requested_url: single.requested_url || target });
          } catch (err) {
            const errMsg = err instanceof Error ? err.message : 'Analysis failed';
            items.push({
              url: target,
              requested_url: target,
              status: 'failed',
              verdict: 'INSUFFICIENT_EVIDENCE',
              action: 'WARN',
              reasons: [errMsg],
              reason: errMsg,
              error: errMsg,
            });
          }
        }
      });

      await Promise.all(workers);
      return { results: items, total: items.length };
    }
  }

  public async recordDecision(payload: RecordDecisionPayload): Promise<{ status: string }> {
    return this.request<{ status: string }>('/api/v1/decisions', {
      method: 'POST',
      body: JSON.stringify({
        scan_id: payload.scan_id,
        url: payload.url,
        decision: payload.decision,
        timestamp: new Date().toISOString(),
      }),
    });
  }

  public async checkHealth(): Promise<{ status: string; subsystems?: Record<string, unknown> }> {
    return this.request<{ status: string; subsystems?: Record<string, unknown> }>('/api/v1/health', {}, 8000);
  }
}

export const extensionApiClient = new ExtensionApiClient();
