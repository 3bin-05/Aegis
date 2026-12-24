import { extensionApiClient } from '../services/api-client';
import { canonicalizeDomainTarget } from '../shared/url-canonicalizer';
import type {
  AnalyzeResponse,
  AnalyzeUrlPayload,
  AuthorizeNavigationPayload,
  BatchItemResult,
  CheckApprovalPayload,
  ExtensionMessage,
  RecordDecisionPayload,
} from '../types/extension';
import {
  DEFAULT_FRONTEND_URL,
  authorizeNavigationRecord,
  cleanupExpiredRecords,
  cleanupTabRecords,
  createPendingNavigation,
  extractRegistrableDomain,
  findActiveAuthorizedRecord,
  getNavigationRecord,
  initNavigationStore,
  isExcludedFromInterception,
  isTabRedirectingForUrl,
  unwrapGoogleRedirectUrl,
  updateNavigationState,
} from './navigation-state';

const LOCAL_CACHE_KEY = 'aegis_local_domain_cache_v1';
const LOCAL_CACHE_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const LOCAL_CACHE_MAX_ENTRIES = 500;
const PIN_HIT_THRESHOLD = 5;

interface LocalDomainCacheEntry {
  key: string;
  result: BatchItemResult;
  checked_at: number;
  last_accessed: number;
  hit_count: number;
  pinned?: boolean;
}

const localDomainCache = new Map<string, LocalDomainCacheEntry>();

// Serialized storage write queue preventing concurrent MV3 storage races
let storageWriteChain: Promise<void> = Promise.resolve();
let persistPending = false;

function enqueueStorageTask<T>(task: () => Promise<T>): Promise<T> {
  const run = storageWriteChain.then(task, task);
  storageWriteChain = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

function safeTabsUpdate(tabId: number, updateProps: chrome.tabs.UpdateProperties): Promise<void> {
  if (!tabId || tabId <= 0) return Promise.resolve();
  return chrome.tabs.update(tabId, updateProps).then(
    () => undefined,
    (err) => {
      const msg = err instanceof Error ? err.message : String(err || '');
      if (msg.includes('No tab with id') || msg.includes('Tabs cannot be edited')) {
        return;
      }
      console.warn(`[AEGIS Gateway] Safe tabs.update notice for tab ${tabId}:`, msg);
    }
  );
}

function safeSendResponse(sendResponse: (res: unknown) => void, payload: unknown): void {
  try {
    sendResponse(payload);
  } catch (err) {
    console.debug('[AEGIS Gateway] Ignored closed message port on sendResponse:', err);
  }
}

async function initLocalDomainCache(): Promise<void> {
  try {
    if (chrome.storage?.local) {
      const data = await chrome.storage.local.get(LOCAL_CACHE_KEY);
      const entries = data?.[LOCAL_CACHE_KEY] as LocalDomainCacheEntry[] | undefined;
      if (Array.isArray(entries)) {
        const now = Date.now();
        for (const entry of entries) {
          if (entry?.key && typeof entry.checked_at === 'number' && now - entry.checked_at < LOCAL_CACHE_TTL_MS) {
            localDomainCache.set(entry.key, {
              ...entry,
              hit_count: typeof entry.hit_count === 'number' ? entry.hit_count : 1,
              pinned: Boolean(entry.pinned),
            });
          }
        }
      }
    }
  } catch (err) {
    console.warn('[AEGIS Local Cache] Failed to hydrate chrome.storage.local:', err);
  }
}

function persistLocalDomainCache(): Promise<void> {
  if (persistPending) {
    return storageWriteChain;
  }
  persistPending = true;
  return enqueueStorageTask(async () => {
    persistPending = false;
    try {
      if (!chrome.storage?.local) return;
      const now = Date.now();
      for (const [k, entry] of localDomainCache.entries()) {
        if (now - entry.checked_at >= LOCAL_CACHE_TTL_MS) {
          localDomainCache.delete(k);
        }
      }

      // Evict least-recently-used unpinned entries first if over capacity
      if (localDomainCache.size > LOCAL_CACHE_MAX_ENTRIES) {
        const sorted = Array.from(localDomainCache.values()).sort((a, b) => {
          const pinA = a.pinned ? 1 : 0;
          const pinB = b.pinned ? 1 : 0;
          if (pinA !== pinB) return pinA - pinB;
          if (a.hit_count !== b.hit_count) return a.hit_count - b.hit_count;
          return a.last_accessed - b.last_accessed;
        });
        const overflow = localDomainCache.size - LOCAL_CACHE_MAX_ENTRIES;
        for (let i = 0; i < overflow; i++) {
          localDomainCache.delete(sorted[i].key);
        }
      }

      await chrome.storage.local.set({
        [LOCAL_CACHE_KEY]: Array.from(localDomainCache.values()),
      });
    } catch (err) {
      console.warn('[AEGIS Local Cache] Failed to persist chrome.storage.local:', err);
    }
  });
}

function getFreshLocalCacheHit(cacheKey: string): BatchItemResult | null {
  const entry = localDomainCache.get(cacheKey);
  if (!entry) return null;
  const now = Date.now();
  if (now - entry.checked_at >= LOCAL_CACHE_TTL_MS) {
    localDomainCache.delete(cacheKey);
    return null;
  }
  entry.last_accessed = now;
  entry.hit_count = (entry.hit_count || 0) + 1;
  if (entry.hit_count >= PIN_HIT_THRESHOLD) {
    entry.pinned = true;
  }
  return {
    ...entry.result,
    cached: true,
    domain_key: cacheKey,
    scanned_at: entry.result.scanned_at || entry.result.scannedAt || new Date(entry.checked_at).toISOString(),
    scannedAt: entry.result.scannedAt || entry.result.scanned_at || new Date(entry.checked_at).toISOString(),
  };
}

function storeLocalCacheItems(items: BatchItemResult[]): void {
  let updated = false;
  const now = Date.now();
  for (const item of items) {
    if (item.status === 'failed' || item.error || item.verdict === 'INSUFFICIENT_EVIDENCE') {
      continue;
    }
    const key =
      item.domain_key ||
      canonicalizeDomainTarget(item.requested_url || item.url).cacheKey;
    if (!key) continue;

    const existing = localDomainCache.get(key);
    const hitCount = (existing?.hit_count || 0) + 1;
    localDomainCache.set(key, {
      key,
      result: { ...item, domain_key: key },
      checked_at: now,
      last_accessed: now,
      hit_count: hitCount,
      pinned: Boolean(existing?.pinned || hitCount >= PIN_HIT_THRESHOLD),
    });
    updated = true;
  }
  if (updated) {
    void persistLocalDomainCache();
  }
}

const localCacheReadyPromise = initLocalDomainCache();

// Initialize navigation storage and cached frontend URL on service worker start
const storeReadyPromise = initNavigationStore();
let cachedFrontendUrl = DEFAULT_FRONTEND_URL;

async function initFrontendUrlCache(): Promise<string> {
  try {
    const data = await chrome.storage.local.get(['frontendUrl']);
    if (data?.frontendUrl && typeof data.frontendUrl === 'string') {
      cachedFrontendUrl = data.frontendUrl.replace(/\/+$/, '');
    }
  } catch (err) {
    console.warn('[AEGIS Gateway] Could not read frontendUrl from storage:', err);
  }
  return cachedFrontendUrl;
}

const frontendUrlReadyPromise = initFrontendUrlCache();

chrome.storage?.onChanged?.addListener((changes, areaName) => {
  if (areaName === 'local' && changes.frontendUrl?.newValue && typeof changes.frontendUrl.newValue === 'string') {
    cachedFrontendUrl = changes.frontendUrl.newValue.replace(/\/+$/, '') || DEFAULT_FRONTEND_URL;
  }
});

/**
 * Retrieves configured frontend base URL.
 */
async function getFrontendBaseUrl(): Promise<string> {
  await frontendUrlReadyPromise;
  return cachedFrontendUrl;
}

/**
 * PRIMARY NAVIGATION INTERCEPTOR (Phase 3)
 * Intercepts top-level HTTP/HTTPS navigation initiated via:
 * - Address bar (omnibox)
 * - Hyperlink clicks
 * - New tabs & new windows
 * - Browser refresh
 * - JavaScript navigation (location.href)
 * - Form submissions
 */
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only intercept top-level main frame navigations
  if (details.frameId !== 0) {
    return;
  }

  const rawUrl = details.url;
  const tabId = details.tabId;

  // Ensure persisted state from chrome.storage.session is restored after SW wake-up
  await storeReadyPromise;

  // 1. Exclude internal browser pages, Google Search, and AEGIS frontend/backend
  if (isExcludedFromInterception(rawUrl)) {
    return;
  }

  const targetUrl = unwrapGoogleRedirectUrl(rawUrl);
  if (isExcludedFromInterception(targetUrl)) {
    return;
  }

  // 2. Check if this exact navigation or same-site redirect has an active authorization
  const authorizedRecord = findActiveAuthorizedRecord(tabId, targetUrl);
  if (authorizedRecord) {
    console.log(`[AEGIS Gateway] Navigation AUTHORIZED for tab ${tabId} -> ${targetUrl}. Allowing without redirect.`);
    return;
  }

  // 3. Allow cached SAFE targets directly if verified within the 30-day local cache window
  await localCacheReadyPromise;
  const targetCanonical = canonicalizeDomainTarget(targetUrl);
  const safeCacheHit = getFreshLocalCacheHit(targetCanonical.cacheKey);
  if (safeCacheHit && safeCacheHit.verdict === 'SAFE') {
    const fastRecord = createPendingNavigation(tabId, targetUrl);
    const extraUrls: string[] = [];
    const redirUrl = (safeCacheHit.checks as Record<string, any> | undefined)?.redirects?.final_url;
    if (typeof redirUrl === 'string' && redirUrl) {
      extraUrls.push(redirUrl);
    }
    authorizeNavigationRecord(fastRecord.navId, targetUrl, 'SAFE', tabId, extraUrls);
    console.log(`[AEGIS Gateway] Local-cache SAFE hit for tab ${tabId} -> ${targetUrl}. Allowing cleanly.`);
    return;
  }

  // 4. Prevent duplicate redirects if tab is already mid-redirect to AEGIS for this URL
  if (isTabRedirectingForUrl(tabId, targetUrl)) {
    console.log(`[AEGIS Gateway] Tab ${tabId} already redirecting for ${targetUrl}. Debouncing duplicate event.`);
    return;
  }

  // 5. Create unique verification record and redirect to AEGIS Frontend
  const record = createPendingNavigation(tabId, targetUrl);
  const frontendBase = await getFrontendBaseUrl();
  const redirectUrl = `${frontendBase}/analyze?url=${encodeURIComponent(targetUrl)}&nav_id=${record.navId}&tab_id=${tabId}`;

  console.log(`[AEGIS Gateway] Intercepting tab ${tabId} -> ${targetUrl}. Redirecting to AEGIS: ${redirectUrl}`);

  await safeTabsUpdate(tabId, { url: redirectUrl });
});

// Track tab cleanup when closed
chrome.tabs?.onRemoved?.addListener((tabId) => {
  cleanupTabRecords(tabId);
});

/**
 * Handle incoming messages from content scripts and extension components.
 */
chrome.runtime.onMessage.addListener((message: ExtensionMessage, sender, sendResponse) => {
  const tabId = sender.tab?.id ?? 0;
  Promise.all([storeReadyPromise, localCacheReadyPromise, frontendUrlReadyPromise])
    .then(() => handleMessage(message, tabId, (res) => safeSendResponse(sendResponse, res)))
    .catch((err) => {
      safeSendResponse(sendResponse, { success: false, error: String(err || 'Service worker error') });
    });
  return true; // Keep channel open for async responses
});

/**
 * Handle external messages from legitimate AEGIS frontend pages (Phase 7).
 */
chrome.runtime.onMessageExternal.addListener((message: ExtensionMessage, sender, sendResponse) => {
  const tabId = sender.tab?.id ?? 0;
  console.log(`[AEGIS Gateway] External message from ${sender.url || sender.origin}:`, message.type);
  Promise.all([storeReadyPromise, localCacheReadyPromise, frontendUrlReadyPromise])
    .then(() => handleMessage(message, tabId, (res) => safeSendResponse(sendResponse, res)))
    .catch((err) => {
      safeSendResponse(sendResponse, { success: false, error: String(err || 'Service worker error') });
    });
  return true;
});

function handleMessage(
  message: ExtensionMessage,
  senderTabId: number,
  sendResponse: (res: unknown) => void
): void {
  switch (message.type) {
    case 'AUTHORIZE_NAVIGATION': {
      const payload = message.payload as AuthorizeNavigationPayload;
      const targetTabId = payload.tabId || senderTabId;

      const authResult = authorizeNavigationRecord(
        payload.navId,
        payload.url,
        payload.verdict,
        targetTabId,
        payload.allowedUrls
      );

      if (!authResult.success) {
        console.warn(`[AEGIS Gateway] Authorization rejected for nav ${payload.navId}: ${authResult.error}`);
        sendResponse({ success: false, error: authResult.error });
        return;
      }

      console.log(`[AEGIS Gateway] Navigation ${payload.navId} AUTHORIZED for tab ${targetTabId}.`);

      const record = authResult.record;
      sendResponse({ success: true, authorized: true, record });

      // Only trigger chrome.tabs.update if the caller explicitly delegates navigation
      // and it hasn't already been resumed by an earlier duplicate call.
      if (payload.navigateNow === true && !authResult.alreadyAuthorized && record && targetTabId > 0) {
        void safeTabsUpdate(targetTabId, { url: record.originalUrl });
      }
      break;
    }

    case 'SET_NAVIGATION_STATE': {
      const payload = message.payload as { navId: string; state: any };
      const updated = updateNavigationState(payload.navId, payload.state);
      sendResponse({ success: updated });
      break;
    }

    case 'GET_NAVIGATION_STATE': {
      const payload = message.payload as { navId: string };
      const record = getNavigationRecord(payload.navId);
      sendResponse({ success: !!record, record });
      break;
    }

    case 'CHECK_APPROVAL': {
      const payload = message.payload as CheckApprovalPayload;
      if (isExcludedFromInterception(payload.url)) {
        sendResponse({ approved: true, excluded: true });
        break;
      }
      const effectiveTabId = payload.tabId || senderTabId;
      const approvedRecord = findActiveAuthorizedRecord(effectiveTabId, payload.url);
      if (approvedRecord) {
        sendResponse({ approved: true, record: approvedRecord });
        break;
      }

      // Check local cache for SAFE sites (e.g., if SW woke mid-load)
      const canonical = canonicalizeDomainTarget(payload.url);
      const cached = getFreshLocalCacheHit(canonical.cacheKey);
      if (cached && cached.verdict === 'SAFE') {
        const fastRec = createPendingNavigation(effectiveTabId, payload.url);
        authorizeNavigationRecord(fastRec.navId, payload.url, 'SAFE', effectiveTabId);
        sendResponse({ approved: true, cached: true, domain: extractRegistrableDomain(payload.url) });
        break;
      }

      // Provide a concrete redirect destination so content scripts never call window.stop() and hang blank
      if (effectiveTabId > 0 && !isTabRedirectingForUrl(effectiveTabId, payload.url)) {
        const rec = createPendingNavigation(effectiveTabId, payload.url);
        const redirectUrl = `${cachedFrontendUrl}/analyze?url=${encodeURIComponent(payload.url)}&nav_id=${rec.navId}&tab_id=${effectiveTabId}`;
        sendResponse({ approved: false, redirectUrl });
      } else {
        sendResponse({ approved: true, redirecting: true });
      }
      break;
    }

    case 'REGISTER_APPROVAL': {
      const payload = message.payload as { tabId: number; url: string; attemptId: string };
      const effectiveTabId = payload.tabId || senderTabId;
      const navId = `nav_reg_${Date.now()}`;
      const record = createPendingNavigation(effectiveTabId, payload.url);
      authorizeNavigationRecord(record.navId, payload.url, 'SAFE', effectiveTabId);
      sendResponse({ registered: true, navId: record.navId });
      break;
    }

    case 'ANALYZE_URL': {
      const payload = message.payload as AnalyzeUrlPayload;
      (async () => {
        await localCacheReadyPromise;
        const canonical = canonicalizeDomainTarget(payload.url);
        const cachedHit = getFreshLocalCacheHit(canonical.cacheKey);
        if (cachedHit) {
          persistLocalDomainCache();
          sendResponse({
            success: true,
            data: { ...cachedHit, requested_url: payload.url },
            attemptId: payload.attemptId,
          });
          return;
        }

        const verdictResponse: AnalyzeResponse = await extensionApiClient.analyzeUrl(
          canonical.targetUrl,
          payload.source || 'chrome_extension'
        );
        storeLocalCacheItems([{ ...verdictResponse, domain_key: canonical.cacheKey }]);
        sendResponse({
          success: true,
          data: { ...verdictResponse, requested_url: payload.url, domain_key: canonical.cacheKey },
          attemptId: payload.attemptId,
        });
      })().catch((error: Error) => {
        sendResponse({
          success: false,
          error: error.message || 'Analysis service unreachable',
          verdict: 'INSUFFICIENT_EVIDENCE',
          action: 'WARN',
        });
      });
      break;
    }

    case 'BATCH_ANALYZE': {
      const rawPayload = message.payload as
        | string[]
        | { urls?: string[]; source?: 'search_guard' | 'gmail_guard' | 'chrome_extension' };
      const urls = Array.isArray(rawPayload)
        ? rawPayload
        : Array.isArray(rawPayload?.urls)
        ? rawPayload.urls
        : [];
      const source = (!Array.isArray(rawPayload) && rawPayload?.source) || 'search_guard';

      (async () => {
        await localCacheReadyPromise;

        const cachedResults: BatchItemResult[] = [];
        const uncachedTargets: string[] = [];
        const seenKeys = new Set<string>();
        let touchedLru = false;

        for (const rawUrl of urls) {
          const clean = (rawUrl || '').trim();
          if (!clean) continue;
          const canonical = canonicalizeDomainTarget(clean);
          if (seenKeys.has(canonical.cacheKey)) continue;
          seenKeys.add(canonical.cacheKey);

          const cached = getFreshLocalCacheHit(canonical.cacheKey);
          if (cached) {
            touchedLru = true;
            cachedResults.push({
              ...cached,
              requested_url: clean,
            });
          } else {
            uncachedTargets.push(canonical.targetUrl);
          }
        }

        if (touchedLru && uncachedTargets.length === 0) {
          persistLocalDomainCache();
        }

        if (uncachedTargets.length === 0) {
          sendResponse({
            success: true,
            data: { results: cachedResults, total: cachedResults.length },
            frontendUrl: cachedFrontendUrl,
          });
          return;
        }

        const freshResponse = await extensionApiClient.batchAnalyze(uncachedTargets, source);
        const freshItems = freshResponse.results || [];
        storeLocalCacheItems(freshItems);

        const combined = [...cachedResults, ...freshItems];
        sendResponse({
          success: true,
          data: { results: combined, total: combined.length },
          frontendUrl: cachedFrontendUrl,
        });
      })().catch((error: Error) => {
        sendResponse({
          success: false,
          error: error.message || 'Unable to reach AEGIS backend',
          frontendUrl: cachedFrontendUrl,
        });
      });
      break;
    }

    case 'RECORD_DECISION': {
      const payload = message.payload as RecordDecisionPayload;
      extensionApiClient
        .recordDecision(payload)
        .then((res) => sendResponse({ success: true, data: res }))
        .catch((err: Error) => sendResponse({ success: false, error: err.message }));
      break;
    }

    case 'GET_CONFIG': {
      Promise.all([extensionApiClient.getBaseUrl(), getFrontendBaseUrl()]).then(
        ([backendUrl, frontendUrl]) => {
          sendResponse({ backendUrl, frontendUrl });
        }
      );
      break;
    }

    case 'SET_CONFIG': {
      const { backendUrl, baseUrl, frontendUrl } = message.payload as {
        backendUrl?: string;
        baseUrl?: string;
        frontendUrl?: string;
      };
      const effectiveBackendUrl = backendUrl || baseUrl;
      const promises: Promise<unknown>[] = [];
      if (effectiveBackendUrl) promises.push(extensionApiClient.setBaseUrl(effectiveBackendUrl));
      if (frontendUrl) {
        cachedFrontendUrl = frontendUrl.replace(/\/+$/, '') || DEFAULT_FRONTEND_URL;
        promises.push(chrome.storage.local.set({ frontendUrl: cachedFrontendUrl }));
      }
      Promise.all(promises).then(() => sendResponse({ success: true }));
      break;
    }

    case 'HEALTH_CHECK': {
      extensionApiClient
        .checkHealth()
        .then((data) => sendResponse({ online: true, data }))
        .catch((err: Error) => sendResponse({ online: false, error: err.message }));
      break;
    }

    default:
      sendResponse({ error: 'Unknown message type' });
      break;
  }
}

// Clean up stale approvals and expired verification records
setInterval(cleanupExpiredRecords, 15000);

console.log('[AEGIS Service Worker] Real-Time Navigation Interception & Gateway Active.');
