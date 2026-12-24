/**
 * AEGIS Navigation Guard (Content Script)
 * Runs at document_start to enforce fail-closed security and provide
 * a seamless communication bridge between the AEGIS Frontend and Extension Service Worker.
 */

function isExtensionContextValid(): boolean {
  return typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id);
}

function safeSendMessage<T = unknown>(
  message: { type: string; payload?: unknown },
  callback?: (response: T | undefined, errorMessage?: string) => void
): void {
  if (!isExtensionContextValid()) {
    callback?.(undefined, 'Extension context invalidated');
    return;
  }

  try {
    chrome.runtime.sendMessage(message, (response: T) => {
      const lastErr = chrome.runtime?.lastError;
      if (lastErr) {
        callback?.(undefined, lastErr.message);
        return;
      }
      callback?.(response);
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to message extension';
    callback?.(undefined, msg);
  }
}

function isGoogleSearchPage(url: string): boolean {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    const isGoogle = /^(?:[a-z0-9-]+\.)*google\.(?:com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2,3})$/.test(host);
    if (!isGoogle) return false;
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

// 1. Identify if current page is the AEGIS Frontend
const currentUrl = window.location.href;
const isLocalhostFrontend =
  (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1') &&
  (window.location.port === '3000' || window.location.port === '5173');

if (isLocalhostFrontend) {
  // Mark DOM so the AEGIS web app knows the extension is installed and active
  document.documentElement.setAttribute('data-aegis-extension-active', 'true');
  document.documentElement.setAttribute('data-aegis-version', '1.0.0');

  // Frontend-to-Extension Messaging Bridge
  window.addEventListener('message', (event) => {
    // Only accept messages from the trusted frontend window
    if (event.source !== window || !event.data || event.data.source !== 'AEGIS_FRONTEND') {
      return;
    }

    const { requestId, type, payload } = event.data;

    safeSendMessage({ type, payload }, (response, errorMessage) => {
      window.postMessage(
        {
          source: 'AEGIS_EXTENSION',
          requestId,
          response: errorMessage ? { success: false, error: errorMessage } : response,
        },
        '*'
      );
    });
  });

  console.log(`[AEGIS Content Script] Frontend Communication Bridge active on ${window.location.host}.`);
} else {
  // 2. Active Tab Protection for External Destinations
  // Check if current top-level navigation has been authorized
  if (window === window.top) {
    const isExcluded =
      currentUrl.startsWith('chrome') ||
      currentUrl.startsWith('edge:') ||
      currentUrl.startsWith('about:') ||
      currentUrl.startsWith('data:') ||
      currentUrl.startsWith('blob:') ||
      isGoogleSearchPage(currentUrl);

    if (!isExcluded) {
      safeSendMessage<{ approved?: boolean; redirectUrl?: string }>(
        {
          type: 'CHECK_APPROVAL',
          payload: { url: currentUrl },
        },
        (res) => {
          // Only halt and redirect if the service worker explicitly returned a recovery redirect URL.
          // Never leave a halted tab with no redirect target (which required a manual refresh).
          if (res && res.approved === false && res.redirectUrl) {
            console.warn('[AEGIS Guard] Unauthorized destination load detected. Redirecting to verification.');
            window.stop();
            window.location.replace(res.redirectUrl);
          }
        }
      );
    }
  }

  // 3. Link Click Interception Helper
  document.addEventListener(
    'click',
    (event: MouseEvent) => {
      // Let special clicks (Ctrl, Cmd, middle click) pass to onBeforeNavigate
      if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey) {
        return;
      }

      let curr: HTMLElement | null = event.target as HTMLElement;
      while (curr && curr !== document.body) {
        if (curr instanceof HTMLAnchorElement && curr.href) {
          const href = curr.href.trim();
          if (
            (href.startsWith('http://') || href.startsWith('https://')) &&
            !href.startsWith(window.location.href + '#') &&
            !curr.hasAttribute('download')
          ) {
            // Service worker's onBeforeNavigate will intercept and evaluate this navigation.
            return;
          }
        }
        curr = curr.parentElement;
      }
    },
    true
  );
}
