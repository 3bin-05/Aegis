import {
  createAegisTagController,
  fixInheritedMirroring,
  type AegisTagItem,
} from '../shared/monochrome-tag';
import { canonicalizeDomainTarget } from '../shared/url-canonicalizer';
import type { BatchAnalyzeResponse, BatchItemResult } from '../types/extension';

const pendingBatch = new Map<string, { rawUrl: string; tags: AegisTagItem[] }>();
const processedAnchors = new WeakSet<HTMLAnchorElement>();
let batchDebounceTimer: number | null = null;
let mutationThrottleTimer: number | null = null;
let lastObservedUrl = window.location.href;
let gmailObserver: MutationObserver | null = null;

// Strictly Gmail UI chrome & static asset hosts (non-mail destinations inside email bodies are scanned dynamically)
const GMAIL_INTERNAL_HOSTS = new Set([
  'mail.google.com',
  'accounts.google.com',
  'contacts.google.com',
  'ssl.gstatic.com',
  'fonts.gstatic.com',
  'ci3.googleusercontent.com',
  'ci4.googleusercontent.com',
  'ci5.googleusercontent.com',
  'ci6.googleusercontent.com',
]);

function isExtensionContextValid(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id);
}

function isGoogleSearchRedirectHost(hostname: string): boolean {
  return /^(?:www\.)?google\.(?:com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2,3})$/.test(hostname.toLowerCase());
}

function getBaseRegistrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/^www\./, '');
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const secondLevel = parts[parts.length - 2];
  const topLevel = parts[parts.length - 1];
  if (topLevel.length === 2 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac'].includes(secondLevel)) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function unwrapEmailUrl(anchor: HTMLAnchorElement): string {
  try {
    const rawHref = (anchor.getAttribute('href') || anchor.href || '').trim();
    if (!rawHref) return '';

    const lower = rawHref.toLowerCase();
    if (
      lower.startsWith('#') ||
      lower.startsWith('mailto:') ||
      lower.startsWith('tel:') ||
      lower.startsWith('sms:') ||
      lower.startsWith('javascript:') ||
      lower.startsWith('cid:') ||
      lower.startsWith('data:') ||
      lower.startsWith('blob:')
    ) {
      return '';
    }

    let candidate = anchor.getAttribute('data-saferedirecturl') || rawHref;
    const parsedInitial = new URL(candidate, window.location.origin);

    if (isGoogleSearchRedirectHost(parsedInitial.hostname) && parsedInitial.pathname.toLowerCase() === '/url') {
      const target = parsedInitial.searchParams.get('q') || parsedInitial.searchParams.get('url');
      if (target) {
        candidate = target.trim();
      }
    }

    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '';
    }

    const host = parsed.hostname.toLowerCase();
    if (GMAIL_INTERNAL_HOSTS.has(host) || host.endsWith('.googleusercontent.com')) {
      return '';
    }
    if (isGoogleSearchRedirectHost(host) && (parsed.pathname === '/' || parsed.pathname.startsWith('/mail'))) {
      return '';
    }

    return parsed.href;
  } catch {
    return '';
  }
}

/**
 * Detects anchor-text vs actual href domain spoofing (e.g., visible text says
 * "https://trusted-service.example/verify" while href points to an unrelated host).
 */
function detectDomainSpoofing(anchor: HTMLAnchorElement, resolvedUrl: string): string | undefined {
  const visibleText = (anchor.textContent || '').trim();
  if (!visibleText || visibleText.length > 300) return undefined;

  let actualHost = '';
  try {
    actualHost = new URL(resolvedUrl).hostname.toLowerCase();
  } catch {
    return undefined;
  }
  const actualBase = getBaseRegistrableDomain(actualHost);

  const explicitUrlMatch = visibleText.match(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})(?:[/:?#]|$)/i);
  const bareDomainMatch = !explicitUrlMatch
    ? visibleText.match(/\b((?:[a-z0-9-]+\.)+(?:com|org|net|io|co|edu|gov|bank|uk|in|de|fr|au|jp|tk|ml|ga|cf|xyz|top|info|biz|ru|cn))\b/i)
    : null;

  const claimedHost = (explicitUrlMatch?.[1] || bareDomainMatch?.[1] || '').toLowerCase();
  if (!claimedHost || claimedHost.includes('..')) return undefined;

  // Ignore email addresses displayed as text when they happen to look like domains
  if (visibleText.includes(`@${claimedHost}`)) return undefined;

  const claimedBase = getBaseRegistrableDomain(claimedHost);
  if (claimedBase && actualBase && claimedBase !== actualBase) {
    return `Domain Spoofing Alert: Link text displays "${claimedHost}" while the actual destination is "${actualHost}".`;
  }
  return undefined;
}

const tagController = createAegisTagController({
  sourceLabel: 'AEGIS Email Link Shield',
  onRetry: (item) => {
    queueTagForBatch(item);
    scheduleBatchFlush(10);
  },
});

function queueTagForBatch(item: AegisTagItem): void {
  if (!pendingBatch.has(item.lookupKey)) {
    pendingBatch.set(item.lookupKey, { rawUrl: item.rawUrl, tags: [] });
  }
  pendingBatch.get(item.lookupKey)!.tags.push(item);
}

function scheduleBatchFlush(delayMs = 200): void {
  if (batchDebounceTimer !== null) {
    window.clearTimeout(batchDebounceTimer);
  }
  batchDebounceTimer = window.setTimeout(processBatch, delayMs);
}

function processBatch(): void {
  if (pendingBatch.size === 0 || !isExtensionContextValid()) return;

  const currentBatch = new Map(pendingBatch);
  pendingBatch.clear();

  const urlsToAnalyze = Array.from(currentBatch.values()).map((entry) => entry.rawUrl);

  try {
    chrome.runtime.sendMessage(
      {
        type: 'BATCH_ANALYZE',
        payload: { urls: urlsToAnalyze, source: 'gmail_guard' },
      },
      (res) => {
        const lastErr = chrome.runtime?.lastError;
        if (lastErr) {
          for (const entry of currentBatch.values()) {
            entry.tags.forEach((tag) => tagController.applyResult(tag, undefined, lastErr.message));
          }
          return;
        }

        if (res?.frontendUrl && typeof res.frontendUrl === 'string') {
          tagController.setFrontendUrl(res.frontendUrl);
        }

        if (!res || !res.success) {
          const errMsg = res?.error || 'Unable to connect to AEGIS backend.';
          for (const entry of currentBatch.values()) {
            entry.tags.forEach((tag) => tagController.applyResult(tag, undefined, errMsg));
          }
          return;
        }

        const responseData = res.data as BatchAnalyzeResponse | undefined;
        const resultsRaw = responseData?.results;
        const resultsByKey = new Map<string, BatchItemResult>();

        if (Array.isArray(resultsRaw)) {
          for (const item of resultsRaw) {
            if (item?.domain_key) {
              resultsByKey.set(item.domain_key, item);
            }
            if (item?.requested_url) {
              resultsByKey.set(canonicalizeDomainTarget(item.requested_url).cacheKey, item);
            }
            if (item?.url) {
              resultsByKey.set(canonicalizeDomainTarget(item.url).cacheKey, item);
            }
          }
        }

        for (const [key, entry] of currentBatch.entries()) {
          const itemResult =
            resultsByKey.get(key) || resultsByKey.get(canonicalizeDomainTarget(entry.rawUrl).cacheKey);
          entry.tags.forEach((tag) => tagController.applyResult(tag, itemResult));
        }
      }
    );
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Extension messaging failed';
    for (const entry of currentBatch.values()) {
      entry.tags.forEach((tag) => tagController.applyResult(tag, undefined, errMsg));
    }
  }
}

function scanGmailBodies(): void {
  if (!isExtensionContextValid()) return;

  const readingPane = document.querySelector('div[role="main"]') || document.body;
  if (!readingPane) return;

  const messageBodies = readingPane.querySelectorAll<HTMLElement>(
    '.a3s.aiL, .a3s, [data-message-id] .ii.gt'
  );

  let foundNew = false;

  messageBodies.forEach((bodyEl) => {
    const anchors = bodyEl.querySelectorAll<HTMLAnchorElement>('a[href]');
    anchors.forEach((anchor) => {
      if (processedAnchors.has(anchor) || anchor.dataset.aegisGmailScanned === 'true') {
        return;
      }
      // Never inject Shadow DOM tags into active Gmail compose, reply, or forward rich-text editors
      if (
        anchor.closest(
          '.aegis-serp-badge-host, #aegis-serp-popover-host, [contenteditable="true"], [role="textbox"], [g_editable="true"], .Am.Al.editable, form'
        )
      ) {
        return;
      }

      const visibleText = (anchor.textContent || '').trim();
      const hasImage = Boolean(anchor.querySelector('img'));
      if (!visibleText && !hasImage) {
        processedAnchors.add(anchor);
        anchor.dataset.aegisGmailScanned = 'true';
        return;
      }

      const rawUrl = unwrapEmailUrl(anchor);
      processedAnchors.add(anchor);
      anchor.dataset.aegisGmailScanned = 'true';
      if (!rawUrl) return;

      const canonical = canonicalizeDomainTarget(rawUrl);
      const spoofingReason = detectDomainSpoofing(anchor, rawUrl);
      const tag = tagController.createTag(canonical.targetUrl, canonical.cacheKey, true, spoofingReason);

      anchor.insertAdjacentElement('afterend', tag.host);
      fixInheritedMirroring(tag.host);

      queueTagForBatch(tag);
      foundNew = true;
    });
  });

  if (foundNew) {
    scheduleBatchFlush(200);
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', scanGmailBodies);
} else {
  scanGmailBodies();
}

window.addEventListener('hashchange', () => {
  lastObservedUrl = window.location.href;
  tagController.closePopover();
  scanGmailBodies();
});

window.addEventListener('popstate', () => {
  lastObservedUrl = window.location.href;
  tagController.closePopover();
  scanGmailBodies();
});

function scheduleThrottledGmailScan(): void {
  if (mutationThrottleTimer !== null) return;
  mutationThrottleTimer = window.setTimeout(() => {
    mutationThrottleTimer = null;
    scanGmailBodies();
  }, 150);
}

if (document.body) {
  gmailObserver = new MutationObserver((mutations) => {
    if (window.location.href !== lastObservedUrl) {
      lastObservedUrl = window.location.href;
      tagController.closePopover();
      scheduleThrottledGmailScan();
      return;
    }

    const hasRelevantMutation = mutations.some((m) => {
      const target = m.target as HTMLElement | null;
      if (!target) return false;
      if (
        target.id === 'aegis-serp-popover-host' ||
        target.id === 'aegis-monochrome-tooltip-host' ||
        target.closest?.('.aegis-serp-badge-host')
      ) {
        return false;
      }
      return m.addedNodes.length > 0;
    });

    if (hasRelevantMutation) {
      scheduleThrottledGmailScan();
    }
  });

  gmailObserver.observe(document.body, {
    childList: true,
    subtree: true,
  });
}

const cleanupGmailGuard = () => {
  gmailObserver?.disconnect();
  gmailObserver = null;
  if (batchDebounceTimer !== null) {
    window.clearTimeout(batchDebounceTimer);
    batchDebounceTimer = null;
  }
  if (mutationThrottleTimer !== null) {
    window.clearTimeout(mutationThrottleTimer);
    mutationThrottleTimer = null;
  }
  tagController.destroy();
};

window.addEventListener('pagehide', cleanupGmailGuard);
window.addEventListener('beforeunload', cleanupGmailGuard);

console.log('[AEGIS GmailGuard] Email link verification active.');
