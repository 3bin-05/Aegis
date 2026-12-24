import type { BatchItemResult, Verdict } from '../types/extension';

export interface AegisTagItem {
  host: HTMLElement;
  shadow: ShadowRoot;
  rawUrl: string;
  lookupKey: string;
  resolvedDomain: string;
  compact: boolean;
  state: 'SCANNING' | Verdict | 'ERROR';
  result?: BatchItemResult;
  errorText?: string;
  spoofingReason?: string;
  isOffline?: boolean;
}

export interface AegisTagControllerConfig {
  frontendUrl?: string;
  sourceLabel?: string;
  onRetry?: (item: AegisTagItem) => void;
}

const TAG_STYLES = `
  :host {
    display: inline-flex !important;
    align-items: center;
    vertical-align: middle;
    margin: 2px 0 2px 8px;
    line-height: 1;
    position: relative;
    z-index: 2;
  }
  :host(.compact) {
    margin: 0 0 0 6px;
  }
  .aegis-pill {
    all: initial;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 9999px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    font-size: 11px;
    font-weight: 700;
    line-height: 1.15;
    letter-spacing: 0.03em;
    cursor: pointer;
    user-select: none;
    box-sizing: border-box;
    background: #FFFFFF;
    color: #000000;
    border: 1px solid #000000;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14);
    transition: transform 0.12s ease, box-shadow 0.12s ease;
    white-space: nowrap;
  }
  :host(.compact) .aegis-pill {
    padding: 2px 7px;
    font-size: 10px;
    gap: 4px;
  }
  .aegis-pill:hover {
    transform: translateY(-0.5px);
    box-shadow: 0 3px 8px rgba(0, 0, 0, 0.25);
  }
  .aegis-pill:focus-visible {
    outline: 2px solid #000000;
    outline-offset: 2px;
  }
  .aegis-pill.scanning {
    background: #FFFFFF;
    color: #000000;
    border: 1px dotted #000000;
    font-weight: 600;
  }
  .aegis-pill.safe {
    background: #FFFFFF;
    color: #000000;
    border: 1px solid #000000;
    font-weight: 700;
  }
  .aegis-pill.suspicious {
    background: #FFFFFF;
    color: #000000;
    border: 1.5px dashed #000000;
    font-weight: 700;
  }
  .aegis-pill.malicious {
    background: #000000;
    color: #FFFFFF;
    border: 1.5px solid #000000;
    box-shadow: 0 0 0 1px #FFFFFF, 0 2px 6px rgba(0, 0, 0, 0.35);
    font-weight: 800;
  }
  .aegis-pill.error {
    background: #FFFFFF;
    color: #000000;
    border: 1px solid #000000;
    font-weight: 600;
  }
  .aegis-spinner {
    width: 10px;
    height: 10px;
    border: 1.5px solid #000000;
    border-top-color: transparent;
    border-radius: 50%;
    animation: aegisSpin 0.8s linear infinite;
    box-sizing: border-box;
  }
  @keyframes aegisSpin {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
  }
`;

const TOOLTIP_STYLES = `
  :host {
    all: initial;
    position: fixed;
    inset: 0;
    z-index: 2147483646;
    pointer-events: none;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }
  .aegis-tooltip {
    position: fixed;
    max-width: 310px;
    background: #000000;
    color: #FFFFFF;
    border: 1px solid #FFFFFF;
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 11px;
    line-height: 1.4;
    box-shadow: 0 10px 25px rgba(0, 0, 0, 0.38);
    box-sizing: border-box;
    pointer-events: none;
  }
  .aegis-tt-domain {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 10.5px;
    font-weight: 700;
    color: #FFFFFF;
    border-bottom: 1px solid rgba(255, 255, 255, 0.25);
    padding-bottom: 4px;
    margin-bottom: 4px;
    word-break: break-all;
  }
  .aegis-tt-reason {
    font-size: 11px;
    color: #FFFFFF;
  }
`;

const POPOVER_STYLES = `
  :host {
    all: initial;
    position: fixed;
    inset: 0;
    z-index: 2147483647;
    pointer-events: none;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }
  .aegis-backdrop {
    position: fixed;
    inset: 0;
    pointer-events: auto;
    background: transparent;
  }
  .aegis-popover {
    position: fixed;
    width: 390px;
    max-width: calc(100vw - 24px);
    max-height: calc(100vh - 24px);
    overflow-y: auto;
    pointer-events: auto;
    background: #FFFFFF;
    color: #000000;
    border: 1.5px solid #000000;
    border-radius: 14px;
    box-shadow: 0 20px 45px rgba(0, 0, 0, 0.28);
    padding: 16px;
    box-sizing: border-box;
  }
  .aegis-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding-bottom: 10px;
    border-bottom: 1px solid #000000;
  }
  .aegis-brand {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .aegis-brand-title {
    font-size: 11.5px;
    font-weight: 800;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #000000;
  }
  .aegis-close {
    all: initial;
    width: 26px;
    height: 26px;
    border-radius: 6px;
    border: 1px solid transparent;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    color: #000000;
    font-size: 16px;
    font-weight: 700;
    font-family: inherit;
  }
  .aegis-close:hover {
    background: #000000;
    color: #FFFFFF;
  }
  .aegis-verdict-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 12px;
  }
  .aegis-verdict-badge {
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    padding: 4px 10px;
    border-radius: 9999px;
    background: #FFFFFF;
    color: #000000;
    border: 1px solid #000000;
  }
  .aegis-verdict-badge.suspicious {
    border: 1.5px dashed #000000;
  }
  .aegis-verdict-badge.malicious {
    background: #000000;
    color: #FFFFFF;
    border: 1.5px solid #000000;
  }
  .aegis-verdict-badge.scanning {
    border: 1px dotted #000000;
  }
  .aegis-meta-chip {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 10px;
    font-weight: 700;
    padding: 3px 8px;
    border-radius: 9999px;
    background: #000000;
    color: #FFFFFF;
    border: 1px solid #000000;
  }
  .aegis-meta-chip.subtle {
    background: #FFFFFF;
    color: #000000;
    border: 1px solid #000000;
  }
  .aegis-url-box {
    margin-top: 10px;
    padding: 8px 10px;
    background: #FFFFFF;
    border: 1px solid #000000;
    border-radius: 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11px;
    color: #000000;
    word-break: break-all;
    line-height: 1.4;
  }
  .aegis-scanned-row {
    margin-top: 8px;
    font-size: 11px;
    color: #000000;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .aegis-section-label {
    margin-top: 12px;
    margin-bottom: 6px;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #000000;
  }
  .aegis-reasons {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .aegis-reason-item {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 8px 10px;
    border-radius: 8px;
    background: #FFFFFF;
    border: 1px solid #000000;
    font-size: 12px;
    line-height: 1.45;
    color: #000000;
  }
  .aegis-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    margin-top: 6px;
    flex-shrink: 0;
    background: #000000;
  }
  .aegis-dot.suspicious {
    background: #FFFFFF;
    border: 1.5px solid #000000;
    box-sizing: border-box;
  }
  .aegis-impersonation {
    margin-top: 10px;
    padding: 9px 10px;
    border-radius: 8px;
    background: #000000;
    border: 1px solid #000000;
    color: #FFFFFF;
    font-size: 11.5px;
    line-height: 1.4;
  }
  .aegis-signals {
    margin-top: 10px;
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .aegis-signal-pill {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 10.5px;
    padding: 3px 7px;
    border-radius: 6px;
    background: #FFFFFF;
    border: 1px solid #000000;
    color: #000000;
  }
  .aegis-footer {
    margin-top: 14px;
    padding-top: 10px;
    border-top: 1px solid #000000;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .aegis-btn-primary {
    all: initial;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 7px 12px;
    border-radius: 8px;
    background: #000000;
    color: #FFFFFF;
    border: 1px solid #000000;
    font-family: inherit;
    font-size: 11.5px;
    font-weight: 700;
    cursor: pointer;
    text-decoration: none;
  }
  .aegis-btn-primary:hover {
    background: #FFFFFF;
    color: #000000;
  }
  .aegis-btn-retry {
    all: initial;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 7px 12px;
    border-radius: 8px;
    background: #FFFFFF;
    border: 1.5px solid #000000;
    color: #000000;
    font-family: inherit;
    font-size: 11.5px;
    font-weight: 700;
    cursor: pointer;
  }
  .aegis-btn-retry:hover {
    background: #000000;
    color: #FFFFFF;
  }
  .aegis-timing {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 10px;
    color: #000000;
  }
`;

export function canonicalUrlKey(url: string): string {
  const lower = url.trim().toLowerCase();
  const schemeIdx = lower.indexOf('://');
  if (schemeIdx === -1) return lower.replace(/\/+$/, '');
  const scheme = lower.slice(0, schemeIdx);
  let rest = lower.slice(schemeIdx + 3);
  if (rest && rest !== '/') {
    rest = rest.replace(/\/+$/, '');
  }
  return `${scheme}://${rest}`;
}

export function extractHostname(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return url;
  }
}

export function fixInheritedMirroring(host: HTMLElement): void {
  try {
    let scaleX = 1;
    let scaleY = 1;
    let curr: HTMLElement | null = host.parentElement;
    while (curr && curr !== document.documentElement) {
      const transform = window.getComputedStyle(curr).transform;
      if (transform && transform !== 'none') {
        const matrix = new DOMMatrixReadOnly(transform);
        if (matrix.a < 0) scaleX *= -1;
        if (matrix.d < 0) scaleY *= -1;
      }
      curr = curr.parentElement;
    }
    if (scaleX < 0 || scaleY < 0) {
      host.style.transform = `scale(${scaleX}, ${scaleY})`;
    }
  } catch {
    // Ignore DOMMatrix errors on unusual transforms
  }
}

function escapeHtml(text: string): string {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

function formatScannedAt(rawDate?: string): string {
  if (!rawDate) return '';
  const parsed = new Date(rawDate);
  if (Number.isNaN(parsed.getTime())) {
    return rawDate;
  }
  return parsed.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function isBackendOfflineMessage(msg?: string): boolean {
  if (!msg) return false;
  const lower = msg.toLowerCase();
  return (
    lower.includes('offline') ||
    lower.includes('unreachable') ||
    lower.includes('unable to connect') ||
    lower.includes('failed to fetch') ||
    lower.includes('timed out') ||
    lower.includes('network') ||
    lower.includes('receiving end does not exist')
  );
}

function getPillContent(state: AegisTagItem['state'], isOffline = false): {
  cls: string;
  label: string;
  iconHtml: string;
} {
  if (state === 'SCANNING') {
    return {
      cls: 'scanning',
      label: 'Scanning...',
      iconHtml: '<span class="aegis-spinner" aria-hidden="true"></span>',
    };
  }
  if (state === 'SAFE') {
    return {
      cls: 'safe',
      label: 'Safe',
      iconHtml:
        '<svg width="11" height="11" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M10 1.944A11.954 11.954 0 012.166 5C2.056 5.649 2 6.319 2 7c0 5.225 3.34 9.67 8 11.317C14.66 16.67 18 12.225 18 7c0-.682-.057-1.35-.166-2.001A11.954 11.954 0 0110 1.944zM14.707 7.707a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l5-5z" clip-rule="evenodd"/></svg>',
    };
  }
  if (state === 'SUSPICIOUS') {
    return {
      cls: 'suspicious',
      label: 'Suspicious',
      iconHtml:
        '<svg width="11" height="11" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/></svg>',
    };
  }
  if (state === 'CRITICAL' || state === 'MALICIOUS') {
    return {
      cls: 'malicious',
      label: 'Malicious',
      iconHtml:
        '<svg width="11" height="11" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M13.477 14.89A6 6 0 015.11 6.524l8.367 8.368zm1.414-1.414L6.524 5.11a6 6 0 018.367 8.367zM18 10a8 8 0 11-16 0 8 8 0 0116 0z" clip-rule="evenodd"/></svg>',
    };
  }
  return {
    cls: 'error',
    label: isOffline ? '[AEGIS: OFFLINE]' : 'Unverified',
    iconHtml:
      '<svg width="11" height="11" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true"><path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-8-3a1 1 0 00-.867.5 1 1 0 11-1.731-1A3 3 0 0113 8a3.001 3.001 0 01-2 2.83V11a1 1 0 11-2 0v-1a1 1 0 011-1 1 1 0 100-2zm0 8a1 1 0 100-2 1 1 0 000 2z" clip-rule="evenodd"/></svg>',
  };
}

function buildSignalPills(res?: BatchItemResult): string {
  if (!res?.checks) return '';
  const pills: string[] = [];
  const ml = res.checks.ml;
  if (ml && typeof ml.phishing_probability === 'number') {
    pills.push(`ML Risk: ${(ml.phishing_probability * 100).toFixed(1)}%`);
  }
  const gsb = res.checks.google_safe_browsing;
  if (gsb && gsb.status) {
    pills.push(`Safe Browsing: ${gsb.threat_detected ? 'Threat Listed' : 'Clean'}`);
  }
  const vt = res.checks.virustotal;
  if (vt && typeof vt.malicious === 'number' && vt.status === 'completed') {
    pills.push(`VirusTotal: ${vt.malicious} flagged`);
  }
  const rdap = res.checks.rdap;
  if (rdap && typeof rdap.domain_age_days === 'number') {
    pills.push(`Domain Age: ${rdap.domain_age_days}d`);
  }

  if (pills.length === 0) return '';
  return `<div class="aegis-signals">${pills
    .map((p) => `<span class="aegis-signal-pill">${escapeHtml(p)}</span>`)
    .join('')}</div>`;
}

export function createAegisTagController(config: AegisTagControllerConfig = {}) {
  let frontendUrl = config.frontendUrl || 'http://127.0.0.1:3000';
  let popoverHost: HTMLElement | null = null;
  let popoverShadow: ShadowRoot | null = null;
  let tooltipHost: HTMLElement | null = null;
  let tooltipShadow: ShadowRoot | null = null;
  let activeItem: AegisTagItem | null = null;

  function setFrontendUrl(url: string): void {
    if (url && typeof url === 'string') {
      frontendUrl = url.replace(/\/+$/, '');
    }
  }

  function ensureTooltipRoot(): ShadowRoot {
    if (tooltipHost && tooltipShadow) return tooltipShadow;
    tooltipHost = document.createElement('div');
    tooltipHost.id = 'aegis-monochrome-tooltip-host';
    tooltipShadow = tooltipHost.attachShadow({ mode: 'open' });
    document.documentElement.appendChild(tooltipHost);
    return tooltipShadow;
  }

  function hideTooltip(): void {
    if (tooltipShadow) {
      tooltipShadow.innerHTML = '';
    }
  }

  function showTooltip(item: AegisTagItem): void {
    if (activeItem === item) return;
    const shadow = ensureTooltipRoot();
    const rect = item.host.getBoundingClientRect();
    const maxW = Math.min(310, window.innerWidth - 20);
    const left = Math.max(10, Math.min(rect.left, window.innerWidth - maxW - 10));
    const top = rect.bottom + 6 + 90 > window.innerHeight ? Math.max(10, rect.top - 78) : rect.bottom + 6;

    const primaryReason =
      item.spoofingReason ||
      item.result?.reasons?.[0] ||
      item.result?.reason ||
      item.errorText ||
      (item.state === 'SCANNING' ? 'Verifying link with AEGIS backend...' : 'Click badge for full breakdown.');

    shadow.innerHTML = `
      <style>${TOOLTIP_STYLES}</style>
      <div class="aegis-tooltip" style="left:${left}px; top:${top}px;">
        <div class="aegis-tt-domain">${escapeHtml(item.resolvedDomain)}</div>
        <div class="aegis-tt-reason">${escapeHtml(primaryReason)}</div>
      </div>
    `;
  }

  let keydownBound = false;
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape' && activeItem) {
      closePopover();
    }
  };

  function ensurePopoverRoot(): ShadowRoot {
    if (popoverHost && popoverShadow) return popoverShadow;
    popoverHost = document.createElement('div');
    popoverHost.id = 'aegis-serp-popover-host';
    popoverShadow = popoverHost.attachShadow({ mode: 'open' });
    document.documentElement.appendChild(popoverHost);

    if (!keydownBound) {
      document.addEventListener('keydown', onKeyDown);
      keydownBound = true;
    }

    return popoverShadow;
  }

  function destroy(): void {
    closePopover();
    hideTooltip();
    if (keydownBound) {
      document.removeEventListener('keydown', onKeyDown);
      keydownBound = false;
    }
    popoverHost?.remove();
    tooltipHost?.remove();
    popoverHost = null;
    popoverShadow = null;
    tooltipHost = null;
    tooltipShadow = null;
  }

  function closePopover(): void {
    activeItem = null;
    if (popoverShadow) {
      popoverShadow.innerHTML = '';
    }
  }

  function openPopover(item: AegisTagItem): void {
    hideTooltip();
    const shadow = ensurePopoverRoot();
    activeItem = item;

    const { cls, label } = getPillContent(item.state, item.isOffline);
    const res = item.result;
    const targetUrl = res?.requested_url || res?.url || item.rawUrl;

    const rect = item.host.getBoundingClientRect();
    const popWidth = Math.min(390, window.innerWidth - 24);
    const left = Math.max(12, Math.min(rect.left, window.innerWidth - popWidth - 12));
    let top = rect.bottom + 8;
    if (top + 340 > window.innerHeight && rect.top > 240) {
      top = Math.max(12, rect.top - 340);
    }

    const baseReasons =
      res?.reasons && res.reasons.length > 0
        ? res.reasons
        : res?.reason
        ? [res.reason]
        : item.errorText
        ? [item.errorText]
        : item.state === 'SCANNING'
        ? ['Real-time security verification is currently in progress against the AEGIS backend.']
        : ['No detailed explanation was returned by the backend for this item.'];

    const reasons = item.spoofingReason ? [item.spoofingReason, ...baseReasons] : baseReasons;

    const imp = res?.domain_impersonation;
    const impBrand = imp?.matched_brand || imp?.possible_match;
    const impOfficial = imp?.official_domain || imp?.official_target_domain;
    const impHtml =
      imp?.is_lookalike && impBrand
        ? `<div class="aegis-impersonation">
            <strong>Brand Impersonation Detected:</strong> Resembles <strong>${escapeHtml(impBrand)}</strong>${
              impOfficial ? ` (Official: <code>${escapeHtml(impOfficial)}</code>)` : ''
            }.
          </div>`
        : '';

    const reportUrl = res?.scan_id
      ? `${frontendUrl}/scan/${encodeURIComponent(res.scan_id)}`
      : `${frontendUrl}/?url=${encodeURIComponent(targetUrl)}`;

    const riskScoreChip =
      typeof res?.risk_score === 'number'
        ? `<span class="aegis-meta-chip">Score: ${res.risk_score}/100</span>`
        : '';
    const actionChip = res?.action
      ? `<span class="aegis-meta-chip subtle">Action: ${escapeHtml(res.action)}</span>`
      : '';
    const cacheChip = res?.cached
      ? `<span class="aegis-meta-chip subtle">Cached</span>`
      : '';

    const scannedDateStr = formatScannedAt(res?.scanned_at || res?.scannedAt || res?.created_at || res?.timestamp);
    const scannedRowHtml = scannedDateStr
      ? `<div class="aegis-scanned-row">
          <span>Last Scanned: <strong>${escapeHtml(scannedDateStr)}</strong></span>
          <span>${res?.cached ? 'Stored Record' : 'Live Scan'}</span>
        </div>`
      : '';

    const timingText =
      typeof res?.analysis_time_ms === 'number' && res.analysis_time_ms > 0
        ? `${Math.round(res.analysis_time_ms)} ms`
        : '';

    shadow.innerHTML = `
      <style>${POPOVER_STYLES}</style>
      <div class="aegis-backdrop" id="aegis-backdrop"></div>
      <div class="aegis-popover" role="dialog" aria-label="AEGIS Threat Breakdown" style="left:${left}px; top:${top}px;">
        <div class="aegis-header">
          <div class="aegis-brand">
            <svg width="16" height="16" viewBox="0 0 20 20" fill="#000000" aria-hidden="true">
              <path fill-rule="evenodd" d="M10 1.944A11.954 11.954 0 012.166 5C2.056 5.649 2 6.319 2 7c0 5.225 3.34 9.67 8 11.317C14.66 16.67 18 12.225 18 7c0-.682-.057-1.35-.166-2.001A11.954 11.954 0 0110 1.944z" clip-rule="evenodd"/>
            </svg>
            <span class="aegis-brand-title">${escapeHtml(config.sourceLabel || 'AEGIS Threat Analysis')}</span>
          </div>
          <button type="button" class="aegis-close" id="aegis-close-btn" aria-label="Close">×</button>
        </div>

        <div class="aegis-verdict-row">
          <span class="aegis-verdict-badge ${cls}">${escapeHtml(label)}</span>
          ${riskScoreChip}
          ${actionChip}
          ${cacheChip}
        </div>

        <div class="aegis-url-box">${escapeHtml(targetUrl)}</div>
        ${scannedRowHtml}

        ${impHtml}

        <div class="aegis-section-label">Backend Findings &amp; Reasons</div>
        <ul class="aegis-reasons">
          ${reasons
            .map(
              (r) => `<li class="aegis-reason-item">
                <span class="aegis-dot ${cls}"></span>
                <span>${escapeHtml(r)}</span>
              </li>`
            )
            .join('')}
        </ul>

        ${buildSignalPills(res)}

        <div class="aegis-footer">
          ${
            item.state === 'ERROR' && config.onRetry
              ? '<button type="button" class="aegis-btn-retry" id="aegis-retry-btn">Retry Scan</button>'
              : `<button type="button" class="aegis-btn-primary" id="aegis-report-btn">View Full Report ↗</button>`
          }
          <span class="aegis-timing">${escapeHtml(timingText)}</span>
        </div>
      </div>
    `;

    shadow.getElementById('aegis-backdrop')?.addEventListener('click', closePopover);
    shadow.getElementById('aegis-close-btn')?.addEventListener('click', closePopover);
    shadow.getElementById('aegis-report-btn')?.addEventListener('click', () => {
      window.open(reportUrl, '_blank', 'noopener,noreferrer');
    });
    shadow.getElementById('aegis-retry-btn')?.addEventListener('click', () => {
      item.state = 'SCANNING';
      item.errorText = undefined;
      item.result = undefined;
      renderTag(item);
      closePopover();
      config.onRetry?.(item);
    });
  }

  function renderTag(item: AegisTagItem): void {
    const { cls, label, iconHtml } = getPillContent(item.state, item.isOffline);
    item.shadow.innerHTML = `
      <style>${TAG_STYLES}</style>
      <button type="button" class="aegis-pill ${cls}" aria-label="AEGIS Security: ${label} (${escapeHtml(item.resolvedDomain)}). Click for threat analysis.">
        ${iconHtml}
        <span>${label}</span>
      </button>
    `;

    const btn = item.shadow.querySelector('button');
    if (btn) {
      btn.addEventListener('mouseenter', () => showTooltip(item));
      btn.addEventListener('mouseleave', hideTooltip);
      btn.addEventListener('focus', () => showTooltip(item));
      btn.addEventListener('blur', hideTooltip);
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        if (activeItem === item) {
          closePopover();
        } else {
          openPopover(item);
        }
      });
    }
  }

  function createTag(rawUrl: string, lookupKey: string, compact = false, spoofingReason?: string): AegisTagItem {
    const host = document.createElement('span');
    host.className = compact ? 'aegis-serp-badge-host compact' : 'aegis-serp-badge-host';
    const shadow = host.attachShadow({ mode: 'open' });

    const stopNav = (e: Event) => {
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
    };
    host.addEventListener('click', stopNav);
    host.addEventListener('mousedown', stopNav);
    host.addEventListener('pointerdown', stopNav);

    const item: AegisTagItem = {
      host,
      shadow,
      rawUrl,
      lookupKey,
      resolvedDomain: extractHostname(rawUrl),
      compact,
      state: 'SCANNING',
      spoofingReason,
    };
    renderTag(item);
    return item;
  }

  function applyResult(item: AegisTagItem, itemResult?: BatchItemResult, transportError?: string): void {
    if (transportError) {
      item.state = item.spoofingReason ? 'SUSPICIOUS' : 'ERROR';
      item.errorText = transportError;
      item.isOffline = isBackendOfflineMessage(transportError);
      item.result = undefined;
    } else if (!itemResult || itemResult.status === 'failed' || itemResult.verdict === 'INSUFFICIENT_EVIDENCE') {
      item.state = item.spoofingReason ? 'SUSPICIOUS' : 'ERROR';
      item.result = itemResult;
      const errMsg = itemResult?.error || itemResult?.reason || 'Backend did not return a verdict for this URL.';
      item.errorText = errMsg;
      item.isOffline = isBackendOfflineMessage(errMsg);
    } else {
      let verdict = itemResult.verdict;
      if (item.spoofingReason) {
        if (verdict === 'SAFE') verdict = 'SUSPICIOUS';
        else if (verdict === 'SUSPICIOUS') verdict = 'CRITICAL';
      }
      item.state = verdict;
      item.result = itemResult;
      item.errorText = undefined;
      item.isOffline = false;
    }

    renderTag(item);
    if (activeItem === item) {
      openPopover(item);
    }
  }

  return {
    createTag,
    applyResult,
    setFrontendUrl,
    closePopover,
    destroy,
  };
}
