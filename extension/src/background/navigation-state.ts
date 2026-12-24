import type { NavigationState, VerificationRecord, Verdict } from '../types/extension';

// In-memory cache for ultra-fast synchronous lookup in onBeforeNavigate
const recordsByNavId = new Map<string, VerificationRecord>();
const activeRedirectsByTab = new Map<number, { url: string; timestamp: number }>();

// Frontend & Backend endpoints to exclude from interception
export const DEFAULT_FRONTEND_URL = 'http://127.0.0.1:3000';
export const DEFAULT_BACKEND_URL = 'http://127.0.0.1:8000';

const MULTI_LEVEL_PUBLIC_SECOND_LEVEL = new Set([
  'co', 'com', 'org', 'net', 'gov', 'gob', 'gouv', 'govt', 'go', 'gv',
  'edu', 'ac', 'ed', 'mil', 'mod', 'police', 'res', 'nic', 'jus', 'leg',
]);

/**
 * Extracts a normalized registrable base domain (e.g., www.example.com -> example.com,
 * login.ox.ac.uk -> ox.ac.uk) so same-site HTTP->HTTPS and www redirects stay authorized.
 */
export function extractRegistrableDomain(urlOrHost: string): string {
  let host = '';
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(urlOrHost)
      ? urlOrHost
      : `https://${urlOrHost}`;
    host = new URL(withScheme).hostname.toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
  } catch {
    host = urlOrHost.trim().toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
  }

  if (!host) return '';
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    return host;
  }

  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;

  const sld = parts[parts.length - 2];
  const tld = parts[parts.length - 1];
  if (tld.length === 2 && MULTI_LEVEL_PUBLIC_SECOND_LEVEL.has(sld) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export function normalizeUrl(url: string): string {
  try {
    const parsed = new URL(url);
    const hostname = parsed.hostname.toLowerCase();
    const pathname = parsed.pathname.replace(/\/+$/, '') || '/';
    return `${parsed.protocol}//${hostname}${pathname}${parsed.search}`;
  } catch {
    return url.trim().toLowerCase();
  }
}

/**
 * Checks if a hostname is a Google Search domain.
 */
export function isGoogleDomain(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return /^(?:[a-z0-9-]+\.)*google\.(?:com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2,3})$/.test(host);
}

/**
 * Checks if a URL is a Google Search page (homepage or search query) rather than a clicked destination.
 */
export function isGoogleSearchUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (!isGoogleDomain(parsed.hostname)) {
      return false;
    }
    const path = parsed.pathname.toLowerCase();
    return (
      path === '/' ||
      path === '/search' ||
      path === '/webhp' ||
      path === '/imghp' ||
      path.startsWith('/search/') ||
      path.startsWith('/complete/') ||
      path.startsWith('/async/')
    );
  } catch {
    return false;
  }
}

/**
 * Unwraps Google's /url?q=... or /url?url=... click-tracking redirects to get the actual destination URL.
 */
export function unwrapGoogleRedirectUrl(url: string): string {
  try {
    const parsed = new URL(url);
    if (isGoogleDomain(parsed.hostname) && parsed.pathname.toLowerCase() === '/url') {
      const target = parsed.searchParams.get('q') || parsed.searchParams.get('url');
      if (target && (target.startsWith('http://') || target.startsWith('https://'))) {
        return target;
      }
    }
  } catch {
    // Ignore parse errors
  }
  return url;
}

/**
 * Checks whether a URL is exempt from security gateway interception.
 * Exclusions are strictly scoped to browser internals, Google Search, and AEGIS frontend/backend.
 */
export function isExcludedFromInterception(url: string): boolean {
  if (!url || typeof url !== 'string') return true;

  const trimmed = url.trim().toLowerCase();

  // 1. Internal browser schemes
  if (
    trimmed.startsWith('chrome://') ||
    trimmed.startsWith('chrome-extension://') ||
    trimmed.startsWith('edge://') ||
    trimmed.startsWith('about:') ||
    trimmed.startsWith('devtools://') ||
    trimmed.startsWith('view-source:') ||
    trimmed.startsWith('data:') ||
    trimmed.startsWith('blob:') ||
    trimmed.startsWith('javascript:') ||
    trimmed.startsWith('file:') ||
    trimmed.startsWith('mailto:')
  ) {
    return true;
  }

  // 2. Only intercept HTTP and HTTPS
  if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
    return true;
  }

  // 3. Do not trigger when searching in Google
  if (isGoogleSearchUrl(url)) {
    return true;
  }

  try {
    const parsed = new URL(url);
    const hostname = parsed.hostname.toLowerCase();
    const port = parsed.port;

    // 4. Narrowly scoped AEGIS Frontend & Backend infrastructure
    const isLocal =
      hostname === 'localhost' ||
      hostname === '127.0.0.1' ||
      hostname === '0.0.0.0' ||
      hostname === '::1';

    if (isLocal) {
      if (port === '3000' || port === '5173' || port === '8000') {
        return true;
      }
      if (!port) {
        return false;
      }
    }
  } catch {
    return true;
  }

  return false;
}

/**
 * Synchronizes records to chrome.storage.session so state survives service worker restarts.
 */
async function persistState(): Promise<void> {
  try {
    if (chrome.storage && chrome.storage.session) {
      const recordsArray = Array.from(recordsByNavId.values());
      await chrome.storage.session.set({ aegis_nav_records: recordsArray });
    }
  } catch (err) {
    console.warn('[AEGIS State] Failed to persist records to storage.session:', err);
  }
}

/**
 * Restores state from chrome.storage.session upon service worker wake-up.
 */
export async function initNavigationStore(): Promise<void> {
  try {
    if (chrome.storage && chrome.storage.session) {
      const data = await chrome.storage.session.get('aegis_nav_records');
      const records = data?.aegis_nav_records as VerificationRecord[] | undefined;
      if (Array.isArray(records)) {
        const now = Date.now();
        for (const r of records) {
          if (r.expiresAt > now) {
            if (!r.registeredDomain) {
              r.registeredDomain = extractRegistrableDomain(r.originalUrl || r.destinationHost);
            }
            recordsByNavId.set(r.navId, r);
          }
        }
      }
    }
  } catch (err) {
    console.warn('[AEGIS State] Failed to restore records from storage.session:', err);
  }
}

/**
 * Creates a unique pending verification record for an unverified navigation.
 */
export function createPendingNavigation(tabId: number, originalUrl: string): VerificationRecord {
  const navId = `nav_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`;
  const normalized = normalizeUrl(originalUrl);
  let destinationHost = '';
  try {
    destinationHost = new URL(originalUrl).hostname.toLowerCase();
  } catch {
    destinationHost = originalUrl;
  }
  const registeredDomain = extractRegistrableDomain(originalUrl);

  const record: VerificationRecord = {
    navId,
    tabId,
    originalUrl,
    normalizedUrl: normalized,
    destinationHost,
    registeredDomain,
    allowedDomains: registeredDomain ? [registeredDomain] : [],
    state: 'PENDING',
    createdAt: Date.now(),
    expiresAt: Date.now() + 90000, // 90s TTL to complete analysis
    consumed: false,
  };

  recordsByNavId.set(navId, record);
  activeRedirectsByTab.set(tabId, { url: normalized, timestamp: Date.now() });

  persistState();

  return record;
}

/**
 * Checks whether an incoming navigation or server-side redirect in a specific tab
 * has an unexpired authorization. Allows same-registrable-domain redirects
 * (e.g. example.com -> www.example.com, http:// -> https://, path changes) and
 * pre-inspected resolved shortener destinations.
 */
export function findActiveAuthorizedRecord(tabId: number, targetUrl: string): VerificationRecord | null {
  const normalized = normalizeUrl(targetUrl);
  const targetRegDomain = extractRegistrableDomain(targetUrl);
  const now = Date.now();

  for (const record of recordsByNavId.values()) {
    if (record.tabId !== tabId || record.state !== 'AUTHORIZED' || now > record.expiresAt) {
      continue;
    }

    if (record.normalizedUrl === normalized) {
      return record;
    }

    if (targetRegDomain && record.registeredDomain && targetRegDomain === record.registeredDomain) {
      return record;
    }

    if (targetRegDomain && Array.isArray(record.allowedDomains) && record.allowedDomains.includes(targetRegDomain)) {
      return record;
    }
  }

  return null;
}

/**
 * Checks if a tab is already in the middle of being redirected for this URL.
 * Prevents recursive redirection storms if multiple events fire in milliseconds.
 */
export function isTabRedirectingForUrl(tabId: number, url: string): boolean {
  const active = activeRedirectsByTab.get(tabId);
  if (!active) return false;

  const normalized = normalizeUrl(url);
  const isRecent = Date.now() - active.timestamp < 3500;
  return isRecent && active.url === normalized;
}

/**
 * Authorizes a navigation record idempotently. Strictly scoped to that destination and tab.
 */
export function authorizeNavigationRecord(
  navId: string,
  url: string,
  verdict: Verdict | 'SUSPICIOUS_PROCEED',
  tabId?: number,
  allowedUrls?: string[]
): { success: boolean; error?: string; record?: VerificationRecord; alreadyAuthorized?: boolean } {
  const record = recordsByNavId.get(navId);
  if (!record) {
    return { success: false, error: `Navigation identifier '${navId}' not found or expired.` };
  }

  if (tabId && tabId > 0 && record.tabId !== tabId) {
    return { success: false, error: 'Tab context mismatch for navigation authorization.' };
  }

  const normalizedInput = normalizeUrl(url);
  const inputRegDomain = extractRegistrableDomain(url);
  const isSameUrl = record.normalizedUrl === normalizedInput;
  const isSameRegDomain =
    Boolean(inputRegDomain) &&
    Boolean(record.registeredDomain) &&
    inputRegDomain === record.registeredDomain;

  if (!isSameUrl && !isSameRegDomain) {
    return { success: false, error: 'Target URL does not match original navigation destination.' };
  }

  if (verdict === 'MALICIOUS' || verdict === 'CRITICAL') {
    return { success: false, error: 'Malicious destinations cannot be authorized.' };
  }

  const alreadyAuthorized = record.state === 'AUTHORIZED';
  const now = Date.now();
  record.state = 'AUTHORIZED';
  record.authorizedAt = record.authorizedAt || now;
  record.verdict = verdict === 'SUSPICIOUS_PROCEED' ? 'SUSPICIOUS' : (verdict as Verdict);
  // Generous active-load window so server redirects / auth flows finish without re-triggering stop
  record.expiresAt = now + (verdict === 'SAFE' ? 120000 : 60000);
  record.consumed = false;

  const domainSet = new Set<string>(record.allowedDomains || []);
  if (record.registeredDomain) domainSet.add(record.registeredDomain);
  if (inputRegDomain) domainSet.add(inputRegDomain);
  if (Array.isArray(allowedUrls)) {
    for (const extraUrl of allowedUrls) {
      if (typeof extraUrl === 'string' && extraUrl.trim()) {
        const extraDomain = extractRegistrableDomain(extraUrl);
        if (extraDomain) domainSet.add(extraDomain);
      }
    }
  }
  record.allowedDomains = Array.from(domainSet);

  activeRedirectsByTab.delete(record.tabId);
  persistState();

  return { success: true, record, alreadyAuthorized };
}

/**
 * Updates a record's state (e.g. ANALYZING, BLOCKED, FAILED).
 */
export function updateNavigationState(navId: string, state: NavigationState): boolean {
  const record = recordsByNavId.get(navId);
  if (!record) return false;

  record.state = state;
  persistState();
  return true;
}

/**
 * Returns a record by navId.
 */
export function getNavigationRecord(navId: string): VerificationRecord | undefined {
  return recordsByNavId.get(navId);
}

/**
 * Removes navigation records tied to a closed tab.
 */
export function cleanupTabRecords(tabId: number): void {
  let changed = false;
  for (const [navId, record] of recordsByNavId.entries()) {
    if (record.tabId === tabId) {
      recordsByNavId.delete(navId);
      changed = true;
    }
  }
  activeRedirectsByTab.delete(tabId);
  if (changed) {
    persistState();
  }
}

/**
 * Periodically cleans up expired records to prevent memory and storage bloat.
 */
export function cleanupExpiredRecords(): void {
  const now = Date.now();
  let changed = false;

  for (const [navId, record] of recordsByNavId.entries()) {
    if (now > record.expiresAt) {
      recordsByNavId.delete(navId);
      changed = true;
    }
  }

  for (const [tabId, redirect] of activeRedirectsByTab.entries()) {
    if (now - redirect.timestamp > 10000) {
      activeRedirectsByTab.delete(tabId);
    }
  }

  if (changed) {
    persistState();
  }
}
