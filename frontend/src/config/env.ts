export interface FrontendEnvConfig {
  apiBaseUrl: string;
  apiTimeoutMs: number;
  healthPollIntervalMs: number;
}

const getDefaultBaseUrl = (): string => {
  if (typeof window !== 'undefined' && window.location.hostname === '127.0.0.1') {
    return 'http://127.0.0.1:8000';
  }
  return 'http://localhost:8000';
};

const parsePositiveInt = (raw: string | undefined, fallback: number): number => {
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.round(n) : fallback;
};

export const envConfig: FrontendEnvConfig = {
  apiBaseUrl: (import.meta.env?.VITE_API_BASE_URL || getDefaultBaseUrl()).trim().replace(/\/+$/, ''),
  apiTimeoutMs: parsePositiveInt(import.meta.env?.VITE_API_TIMEOUT_MS, 30000),
  healthPollIntervalMs: parsePositiveInt(import.meta.env?.VITE_HEALTH_CHECK_INTERVAL_MS, 20000),
};
