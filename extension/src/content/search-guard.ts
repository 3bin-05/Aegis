import {
  createAegisTagController,
  fixInheritedMirroring,
  type AegisTagItem,
} from '../shared/monochrome-tag';
import { canonicalizeDomainTarget } from '../shared/url-canonicalizer';
import type { BatchAnalyzeResponse, BatchItemResult } from '../types/extension';

const pendingBatch = new Map<string, { rawUrl: string; tags: AegisTagItem[] }>();
const processedAnchors = new WeakSet<HTMLAnchorElement>();
const scannedCardKeys = new WeakMap<Element, Set<string>>();
let batchDebounceTimer: number | null = null;
let mutationThrottleTimer: number | null = null;
let lastObservedHref = window.location.href;
let domObserver: MutationObserver | null = null;

function isExtensionContextValid(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id);
}

function isSerpPage(): boolean {
  const path = window.location.pathname.toLowerCase();
  if (path.startsWith('/search')) {
    return true;
  }
  return Boolean(document.querySelector('#search, #rso'));
}

function isGoogleSearchHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return /^(?:www\.)?google\.(?:com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2,3})$/.test(host);
}

function isInternalGoogleUrl(parsed: URL): boolean {
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'webcache.googleusercontent.com' ||
    host.endsWith('.googleusercontent.com') ||
    host.startsWith('translate.google.')
  ) {
    return true;
  }
  return isGoogleSearchHost(host);
}

function unwrapSerpUrl(rawHref: string): string {
  try {
    const trimmed = rawHref.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('javascript:')) {
      return '';
    }

    let candidate = trimmed;
    const parsedInitial = new URL(candidate, window.location.origin);

    if (
      parsedInitial.origin === window.location.origin &&
      parsedInitial.pathname === window.location.pathname &&
      parsedInitial.search === window.location.search
    ) {
      return '';
    }

    if (isGoogleSearchHost(parsedInitial.hostname) && parsedInitial.pathname.toLowerCase() === '/url') {
      const target = parsedInitial.searchParams.get('q') || parsedInitial.searchParams.get('url');
      if (target) {
        candidate = target.trim();
      }
    }

    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '';
    }
    if (isInternalGoogleUrl(parsed)) {
      return '';
    }
    return parsed.href;
  } catch {
    return '';
  }
}

const tagController = createAegisTagController({
  sourceLabel: 'AEGIS Search Threat Analysis',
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

function scheduleBatchFlush(delayMs = 180): void {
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
        payload: { urls: urlsToAnalyze, source: 'search_guard' },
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

function isInsideExcludedUi(el: HTMLElement): boolean {
  if (
    el.closest(
      '#tads, #tadsb, #bottomads, [data-text-ad], [aria-label="Ads"], .uEierd, [data-ad-slot], [role="navigation"], #aegis-serp-popover-host, #aegis-monochrome-tooltip-host, .aegis-serp-badge-host, table.jmjoTe, .HiHjCd, .usJj9c, .sld, [data-sitelink], video-voyager, [data-vid], g-scrolling-carousel, .X5OiLe, .sHEJob, .P94G9b, .WlydOe'
    )
  ) {
    return true;
  }

  const block = el.closest('.MjjYud, [data-hveid]');
  if (block) {
    const heading = block.querySelector('h2, [role="heading"][aria-level="2"]');
    const headingText = (heading?.textContent || '').trim().toLowerCase();
    if (headingText === 'videos' || headingText === 'short videos') {
      return true;
    }
  }
  return false;
}

function getResultCard(anchor: HTMLAnchorElement): Element {
  return (
    anchor.closest('.MjjYud, .g, [data-hveid], tr, li') ||
    anchor.parentElement ||
    anchor
  );
}

function scanSearchResults(): void {
  if (!isExtensionContextValid() || !isSerpPage()) return;

  const container = document.querySelector('#search, #rso') || document.body;
  if (!container) return;

  const anchors = container.querySelectorAll<HTMLAnchorElement>('a[href]');
  let foundNew = false;

  anchors.forEach((anchor) => {
    if (processedAnchors.has(anchor) || anchor.dataset.aegisScanned === 'true') return;
    if (isInsideExcludedUi(anchor)) return;
    if (anchor.getAttribute('aria-hidden') === 'true') return;

    const h3 = anchor.querySelector('h3');
    if (!h3) return;

    const rawUrl = unwrapSerpUrl(anchor.href);
    processedAnchors.add(anchor);
    anchor.dataset.aegisScanned = 'true';
    if (!rawUrl) return;

    const canonical = canonicalizeDomainTarget(rawUrl);
    const lookupKey = canonical.cacheKey;
    const card = getResultCard(anchor);

    let cardKeys = scannedCardKeys.get(card);
    if (!cardKeys) {
      cardKeys = new Set<string>();
      scannedCardKeys.set(card, cardKeys);
    }

    if (cardKeys.has(lookupKey)) {
      return;
    }
    cardKeys.add(lookupKey);

    const tag = tagController.createTag(canonical.targetUrl, lookupKey, false);
    h3.insertAdjacentElement('afterend', tag.host);
    fixInheritedMirroring(tag.host);

    queueTagForBatch(tag);
    foundNew = true;
  });

  if (foundNew) {
    scheduleBatchFlush(180);
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', scanSearchResults);
} else {
  scanSearchResults();
}

window.addEventListener('popstate', () => {
  lastObservedHref = window.location.href;
  tagController.closePopover();
  scanSearchResults();
});

function scheduleThrottledScan(): void {
  if (mutationThrottleTimer !== null) return;
  mutationThrottleTimer = window.setTimeout(() => {
    mutationThrottleTimer = null;
    scanSearchResults();
  }, 150);
}

if (document.body) {
  domObserver = new MutationObserver((mutations) => {
    if (window.location.href !== lastObservedHref) {
      lastObservedHref = window.location.href;
      tagController.closePopover();
      scheduleThrottledScan();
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
      scheduleThrottledScan();
    }
  });

  domObserver.observe(document.body, {
    childList: true,
    subtree: true,
  });
}

const cleanupSearchGuard = () => {
  domObserver?.disconnect();
  domObserver = null;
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

window.addEventListener('pagehide', cleanupSearchGuard);
window.addEventListener('beforeunload', cleanupSearchGuard);

console.log('[AEGIS SearchGuard] Monochrome real-time SERP verification active.');
