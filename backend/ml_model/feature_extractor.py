import re
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from typing import Dict, Any, Optional

import numpy as np
import pandas as pd
import tldextract

# Disable live Public Suffix List HTTP fetches on startup/import for deterministic, offline-safe extraction
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

from .exceptions import InvalidURLError

WORDS = [
    "login", "signin", "sign-in", "verify", "verification",
    "secure", "account", "update", "confirm", "password",
    "credential", "wallet", "bank", "payment", "invoice",
    "recover", "unlock", "authorize", "authentication",
    "support", "alert", "billing", "security", "session",
    "validate", "activate", "claim"
]

# Approved URL Shortener / Redirector Domain Registry (infrastructure redirectors
# where full path/token must be preserved per destination)
SHORT = {
    "tinyurl.com",
    "bit.ly",
    "bitly.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "v.gd",
    "buff.ly",
    "tiny.cc",
    "rebrand.ly",
    "short.io",
    "cutt.ly",
    "t.ly",
    "dub.sh",
    "dub.co",
    "bl.ink",
    "t2m.io",
    "replug.link",
    "lunyb.com",
    "rb.gy",
    "shorturl.at",
    "s.id",
    "clck.ru",
    "lnkd.in",
    "youtu.be",
    "fb.me",
    "pin.it",
    "amzn.to",
    "forms.gle",
    "g.co",
    "aka.ms",
    "apple.co",
    "spoti.fi",
    "wa.me",
    "t.me",
}

TRACKING_QUERY_PARAMS = {
    "fbclid", "gclid", "yclid", "dclid", "msclkid", "srsltid",
    "mc_cid", "mc_eid", "igshid", "_hsenc", "_hsmi", "mkt_tok",
    "ref", "ref_src", "si", "ved", "usg", "ei", "oq", "gs_lcrp",
    "sca_esv", "sourceid", "sxsrf",
}

TLDS = {
    "com", "org", "net", "edu", "gov", "io",
    "co", "ai", "dev", "app", "me", "info",
    "biz", "in", "uk", "de", "fr", "ca", "au"
}


def decompose_domain(url_or_host: str) -> Dict[str, Any]:
    """Use tldextract to decompose any URL or hostname into subdomain, domain, suffix,
    registered_domain (eTLD+1), and subdomain_depth.
    """
    if not url_or_host or not isinstance(url_or_host, str):
        return {
            "full_hostname": "",
            "subdomain": "",
            "domain": "",
            "suffix": "",
            "registered_domain": "",
            "subdomain_depth": 0,
        }

    raw = url_or_host.strip()
    if "://" not in raw:
        raw_for_parse = "https://" + raw
    else:
        raw_for_parse = raw

    try:
        parsed = urlparse(raw_for_parse)
        hostname = (parsed.hostname or "").lower().strip(".")
    except Exception:
        hostname = raw.lower().split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")

    if not hostname:
        return {
            "full_hostname": "",
            "subdomain": "",
            "domain": "",
            "suffix": "",
            "registered_domain": "",
            "subdomain_depth": 0,
        }

    # Preserve raw IPv4 addresses safely without splitting octets as subdomain/suffix
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hostname):
        return {
            "full_hostname": hostname,
            "subdomain": "",
            "domain": hostname,
            "suffix": "",
            "registered_domain": hostname,
            "subdomain_depth": 0,
        }

    extracted = _TLD_EXTRACTOR(hostname)
    subdomain = (extracted.subdomain or "").lower().strip(".")
    domain = (extracted.domain or "").lower().strip(".")
    suffix = (extracted.suffix or "").lower().strip(".")

    if domain and suffix:
        registered_domain = f"{domain}.{suffix}"
    elif domain:
        registered_domain = domain
    else:
        registered_domain = hostname

    subdomain_labels = [lbl for lbl in subdomain.split(".") if lbl]
    return {
        "full_hostname": hostname,
        "subdomain": subdomain,
        "domain": domain,
        "suffix": suffix,
        "registered_domain": registered_domain,
        "subdomain_depth": len(subdomain_labels),
    }


def canonicalize_domain_target(url: str) -> Dict[str, Any]:
    """Canonicalize any URL down to scheme + hostname (plus non-default port) and
    include tldextract decomposition fields. Never uses domain allowlists.
    """
    if url is None or not isinstance(url, str) or not url.strip():
        raise InvalidURLError("URL string cannot be empty or whitespace-only")

    raw = url.strip()
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw):
        raw = "https://" + raw

    parsed_raw = urlparse(raw)
    scheme = (parsed_raw.scheme or "https").lower()
    hostname = (parsed_raw.hostname or "").lower().strip(".")
    if not hostname:
        normalized = normalize_url(url)
        decomp = decompose_domain(normalized)
        return {
            "cache_key": normalized,
            "analysis_url": normalized,
            "hostname": "",
            "subdomain": decomp["subdomain"],
            "registered_domain": decomp["registered_domain"],
            "suffix": decomp["suffix"],
            "subdomain_depth": decomp["subdomain_depth"],
            "is_path_preserved": False,
        }

    port_suffix = ""
    try:
        if parsed_raw.port and not (
            (scheme == "http" and parsed_raw.port == 80) or
            (scheme == "https" and parsed_raw.port == 443)
        ):
            port_suffix = f":{parsed_raw.port}"
    except ValueError:
        port_suffix = ""

    host_with_port = f"{hostname}{port_suffix}"
    decomp = decompose_domain(hostname)
    is_path_preserved = hostname in SHORT

    if is_path_preserved:
        clean_path = (parsed_raw.path or "").rstrip("/")
        filtered_qs = [
            (k, v)
            for k, v in parse_qsl(parsed_raw.query, keep_blank_values=False)
            if not k.lower().startswith("utm_") and k.lower() not in TRACKING_QUERY_PARAMS
        ]
        filtered_qs.sort()
        query_str = urlencode(filtered_qs)
        suffix = clean_path + (f"?{query_str}" if query_str else "")
        cache_key = f"{host_with_port}{suffix}"
        analysis_url = urlunparse((scheme, host_with_port, clean_path or "/", "", query_str, "")).rstrip("/")
    else:
        cache_key = host_with_port
        analysis_url = f"{scheme}://{host_with_port}"

    return {
        "cache_key": cache_key,
        "analysis_url": analysis_url,
        "hostname": hostname,
        "subdomain": decomp["subdomain"],
        "registered_domain": decomp["registered_domain"],
        "suffix": decomp["suffix"],
        "subdomain_depth": decomp["subdomain_depth"],
        "is_path_preserved": is_path_preserved,
    }


def normalize_url(url: str) -> str:
    """Normalize input URL according to XGBoost V6 canonical standards."""
    if url is None or not isinstance(url, str):
        raise InvalidURLError(f"URL must be a non-empty string, got {type(url).__name__}")

    url = url.strip()
    if not url:
        raise InvalidURLError("URL string cannot be empty or whitespace-only")

    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", url):
        url = "https://" + url

    url = url.lower()
    # Strip trailing slashes for canonical equivalence (matching prepare_data_v6 logic)
    if "://" in url:
        scheme, rest = url.split("://", 1)
        if rest and rest != "/":
            rest = rest.rstrip("/")
        url = f"{scheme}://{rest}"

    return url


def entropy(value: str) -> float:
    """Calculate Shannon entropy for a given string."""
    if not value:
        return 0.0

    _, counts = np.unique(list(value), return_counts=True)
    probabilities = counts / counts.sum()
    return float(-(probabilities * np.log2(probabilities)).sum())


def extract_features(url: str) -> Dict[str, Any]:
    """Extract full 51-feature dictionary matching V6 training pipeline logic."""
    normalized = normalize_url(url)
    x = normalized

    parsed = urlparse(x)
    try:
        hostname = (parsed.hostname or "").lower().strip(".")
    except Exception:
        hostname = ""

    path = parsed.path or ""
    query = parsed.query or ""
    full_url = x

    extracted = tldextract.extract(hostname)
    subdomain = extracted.subdomain.lower()
    domain = extracted.domain.lower()
    tld = extracted.suffix.lower()

    digs = sum(c.isdigit() for c in full_url)
    lets = sum(c.isalpha() for c in full_url)
    spec = sum(not c.isalnum() for c in full_url)

    words = sum(word in full_url for word in WORDS)
    is_ip = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hostname))

    try:
        has_port_val = int(parsed.port is not None) if parsed.port else 0
    except ValueError:
        has_port_val = 0

    path_segments = [s for s in path.split("/") if s]

    return {
        "url_length": len(x),
        "hostname_length": len(hostname),
        "registered_domain_length": len(domain),
        "subdomain_length": len(subdomain),
        "path_length": len(path),
        "query_length": len(query),
        "fragment_length": len(parsed.fragment or ""),
        "num_dots": full_url.count("."),
        "num_hyphens": full_url.count("-"),
        "num_underscores": full_url.count("_"),
        "num_slashes": full_url.count("/"),
        "num_question": full_url.count("?"),
        "num_equals": full_url.count("="),
        "num_ampersands": full_url.count("&"),
        "num_at": full_url.count("@"),
        "num_percent": full_url.count("%"),
        "num_colons": full_url.count(":"),
        "num_semicolon": full_url.count(";"),
        "num_digits": digs,
        "num_letters": lets,
        "num_special": spec,
        "digit_ratio": digs / max(len(full_url), 1),
        "letter_ratio": lets / max(len(full_url), 1),
        "special_ratio": spec / max(len(full_url), 1),
        "entropy": entropy(full_url),
        "host_entropy": entropy(hostname),
        "registered_entropy": entropy(domain),
        "path_entropy": entropy(path),
        "num_subdomains": len([s for s in subdomain.split(".") if s]),
        "has_www": int(hostname.startswith("www.")),
        "has_https": int(parsed.scheme == "https"),
        "has_http": int(parsed.scheme == "http"),
        "has_ip_host": int(is_ip),
        "has_port": has_port_val,
        "has_punycode": int("xn--" in hostname),
        "has_encoded_chars": int("%" in full_url),
        "has_double_slash_path": int("//" in path),
        "has_at_symbol": int("@" in full_url),
        "is_shortener": int(hostname in SHORT),
        "suspicious_word_count": words,
        "has_suspicious_word": int(words > 0),
        "tld_length": len(tld),
        "tld_is_common": int(tld in TLDS),
        "host_digit_ratio": sum(c.isdigit() for c in hostname) / max(len(hostname), 1),
        "host_hyphen_ratio": hostname.count("-") / max(len(hostname), 1),
        "path_digit_ratio": sum(c.isdigit() for c in path) / max(len(path), 1),
        "query_parameter_count": query.count("&") + (1 if query else 0),
        "path_segment_count": len(path_segments),
        "max_path_segment_length": max([len(s) for s in path_segments] or [0]),
        "hex_like_token_count": len(re.findall(r"[0-9a-f]{8,}", full_url)),
        "repeated_separator_count": len(re.findall(r"([._-])\1+", full_url)),
    }


def feature_frame(url: str) -> pd.DataFrame:
    """Extract features for a URL and return a clean single-row pandas DataFrame."""
    features = extract_features(url)
    frame = pd.DataFrame([features])
    return frame.replace([np.inf, -np.inf], 0).fillna(0)


AUTHORITY_FEATURE_NAMES = [
    "domain_age_days",
    "is_established_domain",
    "subdomain_depth",
]


def extract_enriched_features(
    url: str,
    domain_age_days: Optional[float] = None,
) -> Dict[str, Any]:
    """Extract the 51 lexical features plus dynamic domain-authority features
    (`domain_age_days`, `is_established_domain`, `subdomain_depth`).
    """
    feats = extract_features(url)
    decomp = decompose_domain(url)
    age_val = float(domain_age_days) if domain_age_days is not None and domain_age_days >= 0 else -1.0
    established = int(age_val > 365.0)

    feats["domain_age_days"] = age_val
    feats["is_established_domain"] = established
    feats["subdomain_depth"] = int(decomp["subdomain_depth"])
    return feats


def summarize_triggered_lexical_features(
    features: Dict[str, Any],
) -> Dict[str, Any]:
    """Highlight lexical and structural features driving initial ML classification
    so the LLM analyst has clear attribution without guessing.
    """
    triggered: Dict[str, Any] = {}
    if features.get("num_subdomains", 0) > 0:
        triggered["num_subdomains"] = int(features["num_subdomains"])
        triggered["subdomain_length"] = int(features.get("subdomain_length", 0))
    if features.get("suspicious_word_count", 0) > 0:
        triggered["suspicious_word_count"] = int(features["suspicious_word_count"])
    if features.get("host_entropy", 0.0) >= 3.2:
        triggered["host_entropy"] = round(float(features["host_entropy"]), 3)
    if features.get("host_hyphen_ratio", 0.0) > 0:
        triggered["host_hyphen_ratio"] = round(float(features["host_hyphen_ratio"]), 3)
    if features.get("host_digit_ratio", 0.0) > 0:
        triggered["host_digit_ratio"] = round(float(features["host_digit_ratio"]), 3)
    if features.get("has_ip_host", 0) == 1:
        triggered["has_ip_host"] = 1
    if features.get("has_punycode", 0) == 1:
        triggered["has_punycode"] = 1
    if features.get("tld_is_common", 1) == 0:
        triggered["tld_is_common"] = 0
    if features.get("url_length", 0) >= 45:
        triggered["url_length"] = int(features["url_length"])
    if features.get("hostname_length", 0) >= 25:
        triggered["hostname_length"] = int(features["hostname_length"])

    # Always include baseline structural summary so the prompt isn't empty
    if not triggered:
        triggered = {
            "url_length": int(features.get("url_length", 0)),
            "hostname_length": int(features.get("hostname_length", 0)),
            "num_subdomains": int(features.get("num_subdomains", 0)),
            "host_entropy": round(float(features.get("host_entropy", 0.0)), 3),
        }
    return triggered