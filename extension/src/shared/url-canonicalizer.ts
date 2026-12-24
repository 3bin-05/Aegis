// Approved URL Shortener / Redirector Domain Registry: preserve full path/query
// solely for URL shorteners/redirectors so distinct short links never share a cache key.
export const PATH_PRESERVING_HOSTS = new Set([
  'tinyurl.com',
  'bit.ly',
  'bitly.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'v.gd',
  'buff.ly',
  'tiny.cc',
  'rebrand.ly',
  'short.io',
  'cutt.ly',
  't.ly',
  'dub.sh',
  'dub.co',
  'bl.ink',
  't2m.io',
  'replug.link',
  'lunyb.com',
  'rb.gy',
  'shorturl.at',
  's.id',
  'clck.ru',
  'lnkd.in',
  'youtu.be',
  'fb.me',
  'pin.it',
  'amzn.to',
  'forms.gle',
  'g.co',
  'aka.ms',
  'apple.co',
  'spoti.fi',
  'wa.me',
  't.me',
]);

const TRACKING_QUERY_PARAMS = new Set([
  'fbclid',
  'gclid',
  'yclid',
  'dclid',
  'msclkid',
  'srsltid',
  'mc_cid',
  'mc_eid',
  'igshid',
  '_hsenc',
  '_hsmi',
  'mkt_tok',
  'ref',
  'ref_src',
  'si',
  'ved',
  'usg',
  'ei',
  'oq',
  'gs_lcrp',
  'sca_esv',
  'sourceid',
  'sxsrf',
]);

export interface CanonicalTarget {
  cacheKey: string;
  targetUrl: string;
  hostname: string;
  isPathPreserved: boolean;
}

/**
 * Canonicalizes a URL down to its root/registered domain for caching & analysis,
 * preserving full paths only for known URL shorteners and multi-tenant redirectors.
 */
export function canonicalizeDomainTarget(rawUrl: string): CanonicalTarget {
  const trimmed = (rawUrl || '').trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  try {
    const parsed = new URL(withScheme);
    const scheme = parsed.protocol === 'http:' ? 'http:' : 'https:';
    const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    const isNonDefaultPort =
      parsed.port &&
      !((scheme === 'http:' && parsed.port === '80') || (scheme === 'https:' && parsed.port === '443'));
    const hostWithPort = isNonDefaultPort ? `${hostname}:${parsed.port}` : hostname;

    const isPathPreserved = PATH_PRESERVING_HOSTS.has(hostname);

    if (isPathPreserved) {
      const cleanPath = parsed.pathname.replace(/\/+$/, '');
      const cleanParams = new URLSearchParams();
      const sortedEntries = Array.from(parsed.searchParams.entries())
        .filter(([k]) => {
          const kl = k.toLowerCase();
          return !kl.startsWith('utm_') && !TRACKING_QUERY_PARAMS.has(kl);
        })
        .sort(([a], [b]) => a.localeCompare(b));
      for (const [k, v] of sortedEntries) {
        cleanParams.append(k, v);
      }
      const qs = cleanParams.toString();
      const suffix = cleanPath + (qs ? `?${qs}` : '');
      return {
        cacheKey: `${hostWithPort}${suffix}`,
        targetUrl: `${scheme}//${hostWithPort}${suffix || '/'}`,
        hostname,
        isPathPreserved: true,
      };
    }

    return {
      cacheKey: hostWithPort,
      targetUrl: `${scheme}//${hostWithPort}/`,
      hostname,
      isPathPreserved: false,
    };
  } catch {
    const fallback = trimmed.toLowerCase().replace(/\/+$/, '');
    return {
      cacheKey: fallback,
      targetUrl: withScheme,
      hostname: fallback,
      isPathPreserved: false,
    };
  }
}
