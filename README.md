# AEGIS — AI-Powered Phishing & Malicious URL Protection System

**AEGIS** is a multi-layered URL security analysis and browser defense system combining a FastAPI backend (`backend/`), a React web dashboard (`frontend/`), and a Chrome Manifest V3 browser extension (`extension/`). It integrates lexical machine learning (`XGBoost` V6 with optional `CatBoost` continuous-learning replacement), network and TLS/DNS/redirect telemetry, external threat intelligence (`VirusTotal` and `Google Safe Browsing`), live domain registration and web-footprint verification (`RDAP`, `python-whois`, and DuckDuckGo search), and local LLM verdict adjudication via `Ollama`.

- **Primary Repository**: [https://github.com/3bin-05/Aegis](https://github.com/3bin-05/Aegis)
- **Original ML Training Repository**: [https://github.com/3bin-05/Aegis-Backend](https://github.com/3bin-05/Aegis-Backend)

---

## 1. Project Overview

AEGIS evaluates HTTP and HTTPS URLs across four coordinated layers before a user visits a destination or interacts with links in Google Search or Gmail:

1. **FastAPI Security Backend (`backend/`)**: Runs `AegisEngine` to orchestrate 30-day Firebase Firestore lookups, 1-hour in-memory Trust Cache lookups, local ML inference (`XGBoost` V6 or conditional `CatBoost`), SSRF-protected network/TLS/DNS/redirect checks, VirusTotal and Google Safe Browsing reputation queries, RDAP/WHOIS registration lookups, DuckDuckGo web footprint searches, deterministic risk scoring (`0–100`), and optional local LLM adjudication (`Ollama`).
2. **Web Dashboard (`frontend/`)**: React 19 + Vite + TypeScript single-page application serving as both a manual URL scanner/threat dossier viewer and the intercepted-navigation verification screen (`/analyze`) for the browser extension.
3. **Chrome Extension (`extension/`)**: Manifest V3 extension combining `Navigation Guard` (top-level `webNavigation` interception and `document_start` enforcement), `SearchGuard` (debounced Google SERP badges), and `Gmail Guard` (email body link scanning and anchor-text domain spoofing checks).

---

## 2. Problem Statement

Phishing and credential-harvesting attacks frequently evade single-signal defenses:

- **URL-only lexical ML classifiers** struggle with legitimate multi-level cloud/application subdomains (e.g., `docs.google.com` or tenant portals) and newly registered lookalike domains whose strings appear benign.
- **Static allowlists and blocklists** decay rapidly as attackers rotate disposable domains and URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.).
- **Reputation feeds alone** (`VirusTotal`, `Google Safe Browsing`) often return no match for zero-day phishing hosts or newly created typosquats before community reporting occurs.
- **Browser-side enforcement** under Chrome Manifest V3 cannot rely on blocking synchronous `webRequest` hooks for arbitrary top-level navigations and must handle client-side redirects, server-side HTTP redirects, and extension service worker restarts without exposing third-party API keys to web pages.

AEGIS addresses these gaps by combining local ML scoring with live infrastructure/registration telemetry, zero client-side API secrets, and optional stateless local LLM adjudication backed by deterministic safety guardrails.

---

## 3. Key Features

- **Strict Three-State Risk Verdicts**: Classifies targets as `SAFE` (`0–29`), `SUSPICIOUS` (`30–69`), or `MALICIOUS` (`70–100`), with deterministic policy actions `ALLOW`, `WARN`, and `BLOCK`.
- **Canonical Domain & Shortener Handling**: Canonicalizes standard URLs to `scheme://host[:port]` while preserving paths and non-tracking query parameters for 37 known URL shorteners/redirectors (`SHORT` / `PATH_PRESERVING_HOSTS`), and unwraps cross-domain redirects prior to downstream scoring.
- **Bundled XGBoost V6 + Conditional CatBoost Model Loading**: Uses `phishguard_xgb_v6.joblib` (51 lexical features reduced by `SelectKBest` to 32 features) by default, and switches to `phishguard_catboost.cbm` (54 features: 51 lexical + 3 domain-authority features) when retrained artifacts exist.
- **Zero Static Domain Allowlists**: `backend/config/allowlist.txt` and `brand_lookalike.py` are intentionally empty/stubbed; legitimacy and brand impersonation are evaluated dynamically from live telemetry and optional LLM adjudication.
- **SSRF-Protected Network Inspection**: Validates hostnames and resolved IPs against loopback, private, link-local, metadata, and reserved ranges before HTTP, TLS, and each redirect hop.
- **Live Registration & Web Footprint Intelligence**: Queries ICANN RDAP with `python-whois` fallback for domain age, registrar, and registrant organization, alongside three concurrent DuckDuckGo searches (`ddgs`) for live entity/incident context.
- **Local LLM Verdict Adjudication via Ollama**: Uses a stateless single-turn structured JSON prompt (default `qwen3:4b-instruct`; `gemma4:e4b` supported as a recommended option) that can adjust risk scores and override preliminary verdicts, while preventing downgrades to `SAFE` when authoritative threat feeds flag a match.
- **Three-Module Chrome MV3 Extension**:
  - `Navigation Guard`: Intercepts top-level navigations, caches `SAFE` verdicts locally for 30 days, reroutes unverified navigations to the AEGIS dashboard `/analyze`, and enforces tab-scoped authorization records.
  - `SearchGuard`: Annotates organic Google Search results via debounced `/api/v1/analyze-batch` requests using Shadow DOM pills and detail popovers.
  - `Gmail Guard`: Scans links inside Gmail message bodies (excluding compose editors), unwraps Google redirect links, and flags visible-text vs. `href` domain mismatches.
- **Zero Client Secrets**: VirusTotal, Google Safe Browsing, and Firebase credentials remain exclusively on the backend.

---

## 4. System Architecture

```mermaid
flowchart TB
    subgraph Clients["Client Layer (Zero Third-Party Secrets)"]
        WebUI["React Web Dashboard (frontend :3000)"]
        ExtSW["Chrome MV3 Service Worker (background.js)"]
        ExtNav["Navigation Guard (document_start)"]
        ExtSerp["SearchGuard (Google SERP)"]
        ExtMail["Gmail Guard (mail.google.com)"]
        LocalCache[("chrome.storage.local 30d Cache")]
        SessionState[("chrome.storage.session Nav Records")]

        ExtNav <--> ExtSW
        ExtSerp --> ExtSW
        ExtMail --> ExtSW
        ExtSW <--> LocalCache
        ExtSW <--> SessionState
        ExtNav <-->|"postMessage Bridge"| WebUI
    end

    subgraph Backend["FastAPI Backend (backend :8000)"]
        API["FastAPI Routers (/api/v1/*) + RateLimit & Security Headers"]
        HistoryMem[("In-Memory History (deque maxlen=200)")]
        Engine["AegisEngine Orchestrator"]
        MemCache[("MemoryCache (1h TTL, 1000 max)")]
        ML["ML Predictor (XGBoost V6 or Conditional CatBoost)"]
        Cyber["CyberOrchestrator (Phase 1 Redirects -> Phase 2 Parallel)"]
        Scorer["Deterministic Risk Scorer & Decision Engine"]
        LocalAI["LocalAIAnalyzer (Ollama /api/chat JSON Schema)"]
        Feedback["FeedbackLogger (feedback_dataset.csv)"]

        API --> HistoryMem
        API --> Engine
        Engine <--> MemCache
        Engine --> ML
        Engine --> Cyber
        Cyber --> Scorer
        ML --> Scorer
        Scorer --> LocalAI
        LocalAI --> Feedback
    end

    subgraph External["External & Local Services"]
        FB[("Firebase Firestore (aegis_domain_verdicts, 30d TTL)")]
        Ollama["Local Ollama Runtime (127.0.0.1:11434)"]
        VT["VirusTotal API v3"]
        GSB["Google Safe Browsing v4"]
        RDAP["RDAP (rdap.org) + WHOIS"]
        DDG["DuckDuckGo Search (ddgs)"]
        Target["Target Host (DNS / TLS / HTTP / Redirects)"]
    end

    WebUI -->|"REST /api/v1/*"| API
    ExtSW -->|"REST /api/v1/*"| API
    Engine <--> FB
    LocalAI <--> Ollama
    Cyber --> VT
    Cyber --> GSB
    Cyber --> RDAP
    Cyber --> DDG
    Cyber --> Target
```

---

## 5. Browser-Extension Protection Workflow

The extension protects users across three surfaces (`Navigation Guard`, `SearchGuard`, and `Gmail Guard`). Unlike legacy designs that used an extension-hosted interstitial and 15-second single-use tokens, the active workflow in `service-worker.ts`, `navigation-state.ts`, `navigation-guard.ts`, `Home.tsx`, and `VerdictCard.tsx` routes uncached top-level navigations through the AEGIS web frontend (`/analyze`) and uses tab-scoped `VerificationRecord` entries persisted in `chrome.storage.session`:

1. **Top-Level Interception (`chrome.webNavigation.onBeforeNavigate`)**: Filters to `frameId === 0` HTTP/HTTPS requests, skips excluded URLs (browser internal schemes, Google Search pages, and AEGIS localhost ports `3000`, `5173`, `8000`), and unwraps Google `/url?q=...` wrappers.
2. **Authorization & Local Cache Fast-Path**:
   - Checks `findActiveAuthorizedRecord(tabId, targetUrl)` for an unexpired `AUTHORIZED` record matching the normalized URL, `registeredDomain`, or `allowedDomains`.
   - Checks `chrome.storage.local` (`aegis_local_domain_cache_v1`, 30-day TTL, max 500 entries). If a fresh `SAFE` entry exists, it immediately creates and authorizes a record (including any cached `redirects.final_url`) and lets the navigation proceed.
3. **Frontend Rerouting**: Debounces duplicate redirects within 3.5 seconds (`isTabRedirectingForUrl`), creates a `PENDING` `VerificationRecord` (`90s` pending TTL), and updates the tab to `${frontendBase}/analyze?url=...&nav_id=...&tab_id=...`.
4. **`document_start` Guard & Bridge (`navigation-guard.ts`)**:
   - On external pages, queries `CHECK_APPROVAL`; if the service worker returns `approved: false` with a `redirectUrl`, it calls `window.stop()` and `window.location.replace(res.redirectUrl)`.
   - On the AEGIS frontend (`localhost`/`127.0.0.1` ports `3000`/`5173`), sets `data-aegis-extension-active="true"` and relays `window.postMessage` (`AEGIS_FRONTEND` <-> `AEGIS_EXTENSION`) messages to `chrome.runtime.sendMessage`.
5. **Frontend Scan & Authorization (`Home.tsx` & `VerdictCard.tsx`)**:
   - `SAFE`: Sends `AUTHORIZE_NAVIGATION` (with `allowedUrls` populated from `redirects.resolved_destination`, `final_url`, and `redirect_chain`), setting `state = 'AUTHORIZED'`, `consumed = false`, and `expiresAt = now + 120000` (120 seconds). `VerdictCard` starts a 3-second countdown (pauseable) and navigates to the destination.
   - `SUSPICIOUS`: Displays warnings with **Go Back to Safety** and **Proceed at Your Own Risk**; proceeding sends `AUTHORIZE_NAVIGATION` with `verdict: 'SUSPICIOUS_PROCEED'`, granting a `60s` (`60000 ms`) active authorization window.
   - `MALICIOUS`: Blocks bypass in the UI (no Proceed button) and is rejected by `authorizeNavigationRecord`.
   - **Backend Offline / Error**: `Home.tsx` renders an error banner without authorizing navigation.

> **Note**: `extension/interstitial.html` and `extension/src/interstitial/Interstitial.tsx` still exist in the extension bundle as a standalone warning page, but active `onBeforeNavigate` interception redirects to `${frontendBase}/analyze` rather than `interstitial.html`.

```mermaid
sequenceDiagram
    actor User
    participant Browser as Chrome Tab & Navigation Guard
    participant SW as Extension Service Worker
    participant Local as chrome.storage.local (30d)
    participant UI as AEGIS Frontend (/analyze)
    participant API as FastAPI Backend (/api/v1/analyze)

    User->>Browser: Navigate to external HTTP/HTTPS URL
    Browser->>SW: webNavigation.onBeforeNavigate (frameId=0)
    SW->>SW: Exclude internals / Google Search / localhost:3000,5173,8000
    SW->>SW: findActiveAuthorizedRecord(tabId, url)

    alt Active AUTHORIZED record (120s SAFE / 60s SUSPICIOUS_PROCEED)
        SW-->>Browser: Allow navigation & same-site/allowed redirects
    else Not yet authorized in tab
        SW->>Local: Lookup canonical cacheKey
        alt Fresh SAFE cache hit (<= 30 days)
            SW->>SW: Create & authorize record (120s TTL)
            SW-->>Browser: Allow navigation immediately
        else Uncached or non-SAFE
            SW->>SW: Create PENDING record (90s TTL, chrome.storage.session)
            SW->>Browser: chrome.tabs.update -> frontend/analyze?url=...&nav_id=...
            Browser->>UI: Load /analyze page
            UI->>API: POST /api/v1/analyze (source="dashboard")
            API-->>UI: Verdict (SAFE / SUSPICIOUS / MALICIOUS) + checks
            alt Verdict == SAFE
                UI->>SW: AUTHORIZE_NAVIGATION (allowedUrls from redirects)
                SW->>SW: Set AUTHORIZED (120s TTL, consumed=false)
                UI->>Browser: 3s countdown -> window.location.href = targetUrl
            else Verdict == SUSPICIOUS
                UI->>User: Warn + optional "Proceed at Your Own Risk" (60s TTL)
            else Verdict == MALICIOUS
                UI->>User: Block navigation (bypass disabled)
            end
        end
    end
```

### SearchGuard & Gmail Guard

- **SearchGuard (`extension/src/content/search-guard.ts`)**: Runs at `document_idle` on Google Search domains, skips ads/video carousels/navigation chrome, unwraps `/url?q=...` links, deduplicates per result card by canonical domain key, batches requests via `BATCH_ANALYZE` (`POST /api/v1/analyze-batch` in chunks of up to 25), caches non-failed results in `chrome.storage.local` for 30 days, and injects Shadow DOM status pills (`Scanning...`, `Safe`, `Suspicious`, `Malicious`, `Unverified` / `[AEGIS: OFFLINE]`) with hover tooltips and detailed click popovers.
- **Gmail Guard (`extension/src/content/gmail-guard.ts`)**: Runs at `document_idle` on `mail.google.com`, inspects anchors inside rendered message bodies (skipping compose/reply editors and internal Google assets), unwraps `data-saferedirecturl` and `/url?q=...` targets, runs client-side `detectDomainSpoofing()` to flag anchor text claiming one domain while `href` points to another registrable domain, and batches backend checks with `source: "gmail_guard"`.

---

## 6. Multi-Layer Threat Detection Pipeline

When `AegisEngine.analyze(url)` (`backend/aegis_engine/engine.py`) executes on a validated URL:

1. **Canonicalization (`canonicalize_domain_target`)**: Normalizes scheme/host/non-default port. Standard domains collapse to `scheme://host[:port]` (`cache_key = host[:port]`); the 37 shortener/redirector hosts in `SHORT` preserve normalized paths and non-tracking query parameters.
2. **Tier 1 Cache Lookups**:
   - **Firebase Firestore (`aegis_domain_verdicts`)**: Checked first for a record <= 30 days old matching `active_model_version`.
   - **In-Process `MemoryCache`**: Checked second for an unexpired entry (default 3600s TTL, max 1000 entries) matching `active_model_version`.
3. **Tier 2 Local ML Classification (`predict_url`)**: Extracts lexical features and runs `XGBoost V6` (or `CatBoost` if `.cbm` + `_meta.json` exist). No static allowlist bypass occurs.
4. **Tier 3 Live Telemetry (`CyberOrchestrator`, when `AEGIS_CYBER_ANALYSIS_ENABLED=true`)**:
   - **Phase 1**: `RedirectAnalyzer` follows up to `AEGIS_MAX_REDIRECTS` (default `5`) hops using `HEAD` (falling back to byte-range `GET` on HTTP `403`/`405`), enforcing SSRF IP/hostname validation at every hop and detecting loops and `HTTPS -> HTTP` downgrades.
   - **Destination Unwrapping**: If redirects resolve cleanly to a different `registered_domain` (`eTLD+1`) without SSRF/loop danger, downstream analyzers target the resolved destination URL and `AegisEngine` re-scores the destination URL with the ML predictor.
   - **Phase 2 (Parallel, `ThreadPoolExecutor(max_workers=7)`)**: Runs `DNSAnalyzer`, `HTTPAnalyzer`, `TLSAnalyzer`, `LocalThreatIntelProvider` (local blocklist + restricted TLD catalog + `VirusTotalClient` + `GoogleSafeBrowsingClient`), `RDAPClient` (+ `python-whois` fallback), and `WebHistoryScraper` (`ddgs`).
5. **Deterministic Risk Scoring & Classification**:
   - `calculate_risk_score()` combines ML probability (`round(prob * 100)`) with `SIGNAL_WEIGHTS` and authoritative overrides.
   - `classify_risk()` maps `0–29` -> `SAFE`, `30–69` -> `SUSPICIOUS`, `70–100` -> `MALICIOUS`.
6. **Tier 4 Local LLM Adjudication (`LocalAIAnalyzer`, when `AEGIS_AI_ENABLED=true`)**:
   - Builds a controlled `AIContext` across four evidence sections (URL/domain decomposition, ML score + triggered lexical features, RDAP/WHOIS registration data, and DuckDuckGo snippets) plus DNS/TLS/HTTP/redirect/threat-intel telemetry.
   - Calls `OllamaProvider` to obtain structured JSON (`verdict`, `confidence`, `verified_entity`, `reason`, `impersonation_detected`, `impersonated_brand`, `official_domain`, `impersonation_technique`).
   - Applies the LLM's verdict and adjusted `final_score` (clamped to `0–29` for `SAFE`, `30–69` for `SUSPICIOUS`, `70–100` for `MALICIOUS`), **except** it refuses to downgrade an authoritative threat-intel match (`known_malicious_match`, `virustotal_malicious`, `google_safebrowsing_threat`) to `SAFE`.
   - If the LLM overrides the ML prediction with `confidence >= AEGIS_FEEDBACK_CONFIDENCE_THRESHOLD` (`0.85`), `FeedbackLogger` appends the sample to `feedback_dataset.csv`.
7. **Persistence & Emergency Fallback**:
   - Results are written to `MemoryCache` when AI did not fail, and to Firebase Firestore only when neither `degraded_engines` nor AI failure occurred.
   - Unhandled primary pipeline errors trigger `_emergency_fallback()`, returning a standalone ML score (or `SUSPICIOUS` / `50` if ML fails).

```mermaid
flowchart LR
    Input["Input URL"] --> Canon["canonicalize_domain_target()"]
    Canon --> FBLookup{"Firebase 30d Cache Hit?"}
    FBLookup -->|Yes| ReturnCached["Return Cached AnalysisResult"]
    FBLookup -->|No| MemLookup{"MemoryCache 1h Hit?"}
    MemLookup -->|Yes| ReturnCached
    MemLookup -->|No| ML1["Local ML Classifier (XGBoost V6 or CatBoost)"]

    ML1 --> Redir["Phase 1: RedirectAnalyzer (SSRF check per hop)"]
    Redir --> Unwrap{"Clean cross-domain redirect?"}
    Unwrap -->|Yes| ML2["Re-evaluate ML on Destination + Target Destination"]
    Unwrap -->|No| Parallel
    ML2 --> Parallel["Phase 2: Parallel Analyzers (DNS, HTTP, TLS, VT, GSB, RDAP/WHOIS, DuckDuckGo)"]

    Parallel --> Scorer["Deterministic Risk Scorer (0-100) & Decision Engine (SAFE <30, SUSPICIOUS 30-69, MALICIOUS >=70)"]
    Scorer --> AIGate{"AEGIS_AI_ENABLED=true?"}
    AIGate -->|No| Store
    AIGate -->|Yes| Ollama["OllamaProvider (/api/chat JSON Schema)"]
    Ollama --> AIValid{"Valid AI Response?"}
    AIValid -->|No| AIFallback["Keep Deterministic Score/Verdict (skip Firestore upsert)"]
    AIValid -->|Yes| Guard{"Authoritative Threat Match & AI == SAFE?"}
    Guard -->|Yes| KeepDet["Reject Downgrade to SAFE"]
    Guard -->|No| ApplyAI["Apply LLM final_verdict & final_score"]
    ApplyAI --> FbLog["FeedbackLogger (if confidence >= 0.85 override)"]
    KeepDet --> Store
    FbLog --> Store["Persist to MemoryCache & Firestore (if non-degraded)"]
```

---

## 7. Deterministic Scoring & Decision Thresholds

### Classification Boundaries (`backend/aegis_engine/decision_engine.py`)

| Classification | Default Score Range | Policy Action | Environment Override |
|---|---:|---|---|
| `SAFE` | `0–29` (`< 30`) | `ALLOW` | `AEGIS_SAFE_THRESHOLD` (default `30`) |
| `SUSPICIOUS` | `30–69` (`30 <= score < 70`) | `WARN` | Between `AEGIS_SAFE_THRESHOLD` and `AEGIS_CRITICAL_THRESHOLD` |
| `MALICIOUS` | `70–100` (`>= 70`) | `BLOCK` | `AEGIS_CRITICAL_THRESHOLD` (default `70`) |

### Signal Weights (`backend/aegis_engine/risk_scorer.py`)

| Signal Type | Weight | Trigger Condition |
|---|---:|---|
| `google_safebrowsing_threat` | `+70` | Google Safe Browsing v4 returns >= 1 threat match |
| `virustotal_malicious` | `+65` | VirusTotal v3 `malicious > 0` |
| `known_malicious_match` | `+60` | Host or parent domain matches `backend/config/blocklist.txt` |
| `brand_impersonation_typosquat` | `+45` | Reserved weight (`brand_lookalike.py` is currently stubbed; LLM handles brand impersonation) |
| `certificate_verification_failed` | `+25` | TLS certificate validation failure (`ssl.SSLCertVerificationError`) |
| `hostname_mismatch` | `+25` | Reserved signal weight in scorer |
| `newly_registered_domain` | `+25` | RDAP/WHOIS `domain_age_days < 14` |
| `certificate_expired` | `+20` | TLS certificate `days_until_expiry < 0` |
| `direct_ip_host` | `+15` | Hostname is a raw IPv4 address |
| `https_to_http_downgrade` | `+15` | Redirect downgraded `https://` to `http://` |
| `excessive_redirects` | `+10` | `redirect_count > 3` |
| `young_domain` | `+10` | RDAP/WHOIS `14 <= domain_age_days < 60` |
| `plain_http` | `+5` | Unencrypted `http://` scheme |
| `official_restricted_domain` | `-15` | Domain suffix matches `RESTRICTED_DOMAINS_CATALOG` / `CC_OFFICIAL_PATTERNS` |
| `virustotal_clean` | `-20` | VirusTotal `harmless >= 3` and `malicious == 0` |

**Deterministic precedence rules in `calculate_risk_score()`**:
- Authoritative threat-intel match (`known_malicious_match`, `virustotal_malicious`, or `google_safebrowsing_threat`): `max(85, min(100, 75 + signal_adjustment))`.
- Brand impersonation signal: `max(70, min(95, 60 + signal_adjustment))`.
- Clean VirusTotal (`virustotal_clean` with no malicious flags): caps ML contribution at `min(base_ml_score, 25)`—if concrete TLS/new-domain/downgrade dangers exist, bounds score to `30–75`; otherwise bounds score to `0–30`.
- Default (no authoritative threat match): caps ML contribution at `min(base_ml_score, 60)` and bounds combined score to `0–75` so statistical URL patterns alone cannot push a site straight above `75` without corroborating telemetry.

---

## 8. Machine Learning Architecture

AEGIS supports **single-model conditional inference** (`backend/ml_model/model_loader.py` and `predictor.py`). **XGBoost and CatBoost do not run as an ensemble**:

- **Default Bundled Model**: `backend/ml_model/existing_model/phishguard_xgb_v6.joblib`
- **Conditional Override Model**: If both `backend/ml_model/existing_model/phishguard_catboost.cbm` and `backend/ml_model/existing_model/phishguard_catboost_meta.json` exist on disk, `load_model()` loads the CatBoost model instead of XGBoost V6.

### Bundled XGBoost V6 Metadata (`phishguard_xgb_v6.joblib`)

Inspected directly from the serialized artifact:

- **Estimator**: `xgboost.sklearn.XGBClassifier`
- **Feature Extractor**: `51` lexical and structural URL features (`extract_features()` in `backend/ml_model/feature_extractor.py`)
- **Feature Selector**: `sklearn.feature_selection.SelectKBest(mutual_info_classif, k=32)` selecting **32** features
- **Classification Threshold**: `0.7125` (`0.7125000000000005`, chosen on validation split in `train_v6.py`)
- **Hyperparameters**:
  - `objective="binary:logistic"`, `eval_metric="logloss"`, `tree_method="hist"`
  - `n_estimators=300`, `max_depth=3`, `learning_rate=0.025`, `min_child_weight=12`
  - `subsample=0.7`, `colsample_bytree=0.85`, `gamma=0`, `reg_alpha=0.05`, `reg_lambda=1`
  - `scale_pos_weight=10.918669536450237`, `random_state=42`, `enable_categorical=True`
- **32 Selected Features inside `phishguard_xgb_v6.joblib`**:
  `url_length`, `hostname_length`, `registered_domain_length`, `subdomain_length`, `path_length`, `query_length`, `num_dots`, `num_hyphens`, `num_slashes`, `num_question`, `num_colons`, `num_digits`, `num_letters`, `num_special`, `digit_ratio`, `letter_ratio`, `special_ratio`, `entropy`, `host_entropy`, `registered_entropy`, `path_entropy`, `num_subdomains`, `has_www`, `has_https`, `has_http`, `tld_length`, `tld_is_common`, `host_hyphen_ratio`, `path_digit_ratio`, `query_parameter_count`, `path_segment_count`, `max_path_segment_length`.

> **Resolution of `selected_features.json` (24) vs. `SelectKBest` (32) Discrepancy**: `backend/ml_model/existing_model/selected_features.json` lists **24** features because the earlier `train_v2.py` script in `3bin-05/Aegis-Backend` used `SelectKBest(..., k=min(24, ...))` and wrote `selected_features.json`. Later `train_v3.py` and `train_v6.py` scripts increased selection to `k=min(32, ...)` and saved the 32-feature `selector` inside `phishguard_xgb_v6.joblib` without rewriting `selected_features.json`. Runtime inference uses the 51-column `feature_names` and 32-feature `selector` inside the `.joblib` artifact, not `selected_features.json`.

### Conditional CatBoost Schema (`retrain_catboost.py`)

When trained via `retrain_catboost.py`, the CatBoost classifier uses **54 features**: the 51 lexical features plus 3 dynamic domain-authority features (`AUTHORITY_FEATURE_NAMES`: `domain_age_days`, `is_established_domain`, `subdomain_depth`), with no `SelectKBest` selector (`selector: None`) and default threshold `0.5`.

---

## 9. Training Datasets and Preprocessing

From the original training repository ([https://github.com/3bin-05/Aegis-Backend](https://github.com/3bin-05/Aegis-Backend)):

1. **Base Dataset Assembly (`prepare_data.py`)**:
   - **Phishing URLs (label `1`)**: Loaded from PhishTank `online-valid.csv` (deduplicated by `url`).
   - **Benign Candidates (label `0`)**: Loaded from Tranco `top-1m.csv` (`https://{domain}/`), removing any domain whose registrable key overlaps with PhishTank.
   - **Sampling**: Defaults to `--max-phishing 100000` and `--max-benign 100000` (`random_state=42`) written to `data/urls.csv`. Note that Tranco is a popularity ranking, not a formal ground-truth safety certification.
2. **Scheme & `www` Augmentation (`prepare_data_v3.py` & `prepare_data_v6.py`)**:
   - `prepare_data_v3.py` deduplicates canonical URLs (`rstrip("/")`), expands each benign URL into 4 variants (`https://{d}/`, `http://{d}/`, `https://www.{d}/`, `http://www.{d}/`) into `data/urls_v3.csv`, and drops any augmented domain present in phishing domains.
   - `prepare_data_v6.py` expands benign augmentation to 8 variants (with and without trailing `/`) into `data/urls_v6.csv` so scheme/trailing-slash differences do not cause artificial distribution shifts at inference time.
3. **Domain-Grouped Splitting & Tuning (`train_v6.py`)**:
   - Uses `GroupShuffleSplit` grouped by `tldextract` registrable domain (`eTLD+1`) for a `70%` train / `15%` validation / `15%` test split so variants of the same domain never leak across splits.
   - Fits `SelectKBest(mutual_info_classif, k=32)` only on the training split, tunes `XGBClassifier` via 3-fold `RandomizedSearchCV` (`scoring="accuracy"`, default `40` iterations), and sweeps validation thresholds (`0.10`–`0.90` in `0.0025` steps) to maximize validation accuracy.

### Distinguishing Auxiliary Datasets from Verified Training Inputs

- **`data/PhishOFE_ds.csv`** (101,063 rows of pre-extracted URL and HTML/DOM features in `Aegis-Backend`) and **`PhiUSIIL`** (optional `--download-phiusiil` via `ucimlrepo` ID `967` in `prepare_data_v3.py`) exist in the training repository as separate/optional datasets. Neither `prepare_data_v6.py` nor `train_v6.py` automatically merges `PhishOFE_ds.csv` or `PhiUSIIL` into the V6 training input.
- The raw `online-valid.csv`, `tranco_top1m.csv`, and `urls_v6.csv` files are not committed in either repository; therefore exact source row counts, collection timestamps, and CLI arguments used in the final `phishguard_xgb_v6.joblib` run cannot be independently verified from committed CSVs alone. (The stored `scale_pos_weight` of `10.9187` and test split class ratio of `118,030` benign vs. `10,696` phishing are consistent with 8-variant benign augmentation over a PhishTank + Tranco split.)

---

## 10. Model Performance and Confusion Matrix

The metrics below come directly from `backend/ml_model/existing_model/metrics.json` (and the identical embedded `metrics` dictionary inside `phishguard_xgb_v6.joblib`). **These numbers evaluate the standalone XGBoost V6 URL classifier on its offline 15% domain-grouped test split—not end-to-end AEGIS system accuracy** (which also depends on live telemetry, reputation APIs, RDAP/DuckDuckGo, and local LLM adjudication).

| Metric | Value |
|---|---:|
| **Accuracy** | `99.63%` (`0.996279`) |
| **Balanced Accuracy** | `97.93%` (`0.979266`) |
| **Precision** | `99.62%` (`0.996212`) |
| **Recall** | `95.89%` (`0.958863`) |
| **F1 Score** | `97.72%` (`0.977181`) |
| **ROC-AUC** | `0.9954` (`0.995385`) |
| **Evaluation Samples** | `128,726` |

### Confusion Matrix (`metrics.json`)

| Actual \ Predicted | Benign (`0`) | Phishing (`1`) |
|---|---:|---:|
| **Benign (`0`)** | `117,991` (TN) | `39` (FP) |
| **Phishing (`1`)** | `440` (FN) | `10,256` (TP) |

---

## 11. Threat Intelligence Integrations

Implemented in `backend/cyber_analysis/threat_intel/` and `backend/cybersec_tools/reputation/`:

- **Google Safe Browsing API v4 (`safe_browsing.py`)**: Sends `POST https://safebrowsing.googleapis.com/v4/threatMatches:find` checking `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, and `POTENTIALLY_HARMFUL_APPLICATION` across `ANY_PLATFORM`. Uses `AEGIS_EXTERNAL_API_TIMEOUT` (default `3.0s`), 1 retry with exponential backoff on `429`/`502`/`503`/`504`/timeouts, and a circuit breaker (`failure_threshold=4`, `recovery_timeout_seconds=30.0`). Returns `missing_api_key` when `GOOGLE_SAFE_BROWSING_API_KEY` is unset.
- **VirusTotal API v3 (`virustotal.py`)**: Queries `GET https://www.virustotal.com/api/v3/urls/{base64_url_id}`. Treats HTTP `404` as `not_in_dataset` (not a circuit failure), emits `virustotal_malicious` when `malicious > 0`, and emits `virustotal_clean` (`-20` score adjustment) when `harmless >= 3` and `malicious == 0`. Returns `missing_api_key` when `VIRUSTOTAL_API_KEY` is unset.
- **Restricted TLD Catalog (`official_domains.py`)**: Matches `RESTRICTED_DOMAINS_CATALOG` and `CC_OFFICIAL_PATTERNS` (`.gov`, `.mil`, `.int`, `.edu`, `.ac.uk`, `.gov.in`, `.bank`, etc.) to emit informational `official_restricted_domain` (`-15`) telemetry without bypassing threat checks.
- **Local Blocklist (`backend/config/blocklist.txt`)**: Subdomain-aware lookup (`known_malicious_match`); intentionally empty by default.
- **Empty / Non-Active Modules**: `backend/cybersec_tools/reputation/phishtank.py` is currently an **empty 0-byte file**—there is **no runtime PhishTank API lookup** in the active backend. Similarly, `backend/cybersec_tools/webpage/{form_analyzer,html_analyzer,iframe_analyzer}.py` are 0-byte placeholders; AEGIS does not perform runtime HTML/DOM/form/iframe parsing.

---

## 12. Domain Registration and Web Intelligence

- **RDAP + WHOIS Fallback (`backend/cybersec_tools/reputation/rdap.py`)**:
  - Uses `tldextract` (`decompose_domain`) so queries target the registrable root domain (`eTLD+1`) rather than failing on subdomains.
  - Queries `https://rdap.org/domain/{registered_domain}` with `AEGIS_EXTERNAL_API_TIMEOUT` (default `3.0s`), retry, and circuit-breaker isolation, caching positive lookups in memory for `600s` (up to `512` domains).
  - Extracts `registration_date`, `expiration_date`, `domain_age_days`, `registrar`, `registrant_org`, `status_codes`, `nameservers`, and `privacy_redacted` (`"registrant"` missing from RDAP entity roles or redacted text).
  - Automatically falls back to `python-whois` (`whois.whois(registered_domain)`) whenever `domain_age_days`, `registrar`, or `registrant_org` is missing from RDAP or RDAP returns `404`.
- **DuckDuckGo Web Footprint Scraper (`backend/cybersec_tools/reputation/web_history.py`)**:
  - Uses `ddgs` (`DDGS().text(...)`) concurrently across three targeted queries (up to 3 snippets each, cached for `600s`, max `512` entries):
    1. `"{registered_domain}" official site OR company`
    2. `"{full_hostname}" "{registered_domain}"`
    3. `"{registered_domain}" phishing OR scam OR malware`
  - Emits `live_web_presence` and `web_threat_mentions` signals and passes snippet titles, URLs, and text to the Local AI adjudicator so brand ownership and platform legitimacy are verified from live search evidence rather than hardcoded brand lists.

---

## 13. Local AI Integration

AEGIS uses a stateless, model-agnostic local AI layer (`backend/local_ai/`) connected to a local **Ollama** runtime (`OllamaProvider` in `backend/local_ai/providers/ollama.py`):

- **Configured Default Model**: `qwen3:4b-instruct` (configured in `local_ai/config.py` and `backend/.env.example`).
- **Recommended Alternative Option**: **Gemma 4 E4B** (`gemma4:e4b`). Pull and configure it as an optional model swap—it is not the repository default, and its security adjudication accuracy has not been independently benchmarked in this repository.

```bash
ollama pull gemma4:e4b
```

```env
AEGIS_AI_ENABLED=true
AEGIS_AI_PROVIDER=ollama
AEGIS_AI_MODEL=gemma4:e4b
AEGIS_AI_BASE_URL=http://127.0.0.1:11434
```

### Prompt & Structured Output Contract

- `OllamaProvider.generate()` calls `POST {base_url}/api/chat` with `messages` trimmed to the stateless `[system, user]` turn, `think: false`, `stream: false`, `format: DOMAIN_VERDICT_JSON_SCHEMA`, `num_ctx: max(4096, int(num_ctx))`, and a concurrency semaphore (`threading.Semaphore(2)`) to bound VRAM usage during batch scans.
- On FastAPI startup (`api/app.py` lifespan), a background thread invokes `provider.warm_up(cfg.model)` when `AEGIS_AI_ENABLED=true` and Ollama is healthy.
- `parse_ai_response()` strips any `<think>...</think>` blocks or Markdown code fences, parses JSON, normalizes `verdict` (`safe` / `suspicious` / `malicious`), clamps `final_score` to match the three score bands (`0–29`, `30–69`, `70–100`), and upgrades `SAFE` to `SUSPICIOUS` if `impersonation_detected` is `true` with an `impersonated_brand`.

### Graceful Degradation

When Ollama is offline, unreachable, disabled, missing the configured model, timed out, circuit-open, or emits unparseable output, `LocalAIAnalyzer` returns `available=False` with a typed `AIStatus` (`disabled`, `unavailable`, `model_not_found`, `timeout`, `invalid_response`, `provider_error`). `AegisEngine` retains the deterministic score/classification, sets `signals["ai_fallback"]`, and avoids writing the fallback result to `MemoryCache` or Firestore.

---

## 14. Continuous-Learning and CatBoost Retraining Pipeline

`FeedbackLogger` (`backend/ml_model/feedback_logger.py`) records high-confidence (`llm_confidence >= AEGIS_FEEDBACK_CONFIDENCE_THRESHOLD`, default `0.85`) LLM overrides of initial ML predictions:

- **Logged Cases**:
  1. ML flagged risk (`ml_prediction == 1` or `ml_probability >= 0.30`) and LLM adjudicated `"safe"` -> logged with `label = 0`.
  2. ML predicted benign (`ml_prediction == 0`) and LLM adjudicated `"malicious"` -> logged with `label = 1`.
- **Storage**: Appends deduplicated rows (`full_hostname|label`) containing metadata, 51 lexical features, 3 domain-authority features (`domain_age_days`, `is_established_domain`, `subdomain_depth`), and `label` to `backend/ml_model/data/feedback_dataset.csv` (and optionally Firestore collection `aegis_ml_feedback` if an Admin SDK client is active).
- **Retraining (`backend/ml_model/retrain_catboost.py`)**: Merges `feedback_dataset.csv` (default `feedback_weight=10.0`) with an optional `--original-data` CSV/Parquet (`base_weight=1.0`), runs an 80/20 stratified holdout check when class counts permit, trains `CatBoostClassifier` (`iterations=350`, `learning_rate=0.08`, `depth=6`, `loss_function="Logloss"`), and atomically writes `phishguard_catboost.cbm` and `phishguard_catboost_meta.json` (`model_version: "catboost_v1"`).

```powershell
# Run from backend/ with virtual environment active
.\.venv\Scripts\python.exe -m ml_model.retrain_catboost --feedback ml_model/data/feedback_dataset.csv --original-data path/to/base_urls.csv
```

> **Important**: `feedback_dataset.csv` is populated from **automated LLM adjudications, not verified human ground truth**. Errors or hallucinations from the local LLM can introduce noisy labels, and `feedback_weight=10.0` amplifies their influence during CatBoost training. Any retrained `.cbm` artifact should be evaluated against an independent, human-verified benchmark before production use.

```mermaid
flowchart LR
    Override["Uncached Scan: High-Confidence LLM Override (confidence >= 0.85)"] --> Check{"ml_flagged & safe -> 0 OR ml_pred==0 & malicious -> 1"}
    Check -->|No| Skip["Do not log"]
    Check -->|Yes| Dedup["Deduplicate by full_hostname + label"]
    Dedup --> CSV[("backend/ml_model/data/feedback_dataset.csv")]
    Dedup -.->|"If Admin SDK active"| FBFeedback[("Firestore: aegis_ml_feedback")]
    Base[("Optional --original-data (base_weight=1.0)")] --> Merge["Merge & Weight (feedback_weight=10.0)"]
    CSV --> Merge
    Merge --> Val["Stratified 80/20 Holdout Metrics (if >= 20 rows & >= 4 per class)"]
    Merge --> Fit["Fit CatBoostClassifier (54 features)"]
    Fit --> Save["Atomic Write: phishguard_catboost.cbm + phishguard_catboost_meta.json"]
    Save --> Load["Next load_model() switches from XGBoost V6 to catboost_v1"]
```

---

## 15. Caching and Firebase Architecture

AEGIS maintains **four distinct state/cache layers** with separate scopes and TTLs:

| Layer | Location / Mechanism | Keying | TTL / Capacity | Behavior & Caveats |
|---|---|---|---|---|
| **Chrome Extension Local Cache** | `chrome.storage.local` (`aegis_local_domain_cache_v1`) | Canonical `cacheKey` (host or shortener+path) | **30 days**, max `500` entries | Skips failed / `INSUFFICIENT_EVIDENCE` results; pins entries with `hit_count >= 5`; LRU eviction for unpinned items. Allows cached `SAFE` hits directly in `onBeforeNavigate`. |
| **Firebase Firestore Domain Store** | `aegis_domain_verdicts` (`backend/firebase/firestore.py`) | `domain_doc_id(cache_key)` | **30 days** (`THIRTY_DAYS_MS`) | Uses Firebase Admin SDK (`FIREBASE_CREDENTIALS_PATH` / `GOOGLE_APPLICATION_CREDENTIALS`) or Firestore REST API (`FIREBASE_PROJECT_ID` + `FIREBASE_API_KEY`). Checks `model_version` freshness; skips persisting degraded or AI-failed scans. |
| **Backend In-Memory Trust Cache** | `MemoryCache` (`backend/cache/memory_cache.py`) | `normalize_url(url)` | **1 hour** (`3600s` via `AEGIS_CACHE_TTL_SECONDS`), max `1000` entries (`AEGIS_CACHE_MAX_ENTRIES`) | Thread-safe LRU eviction; checks `active_model_version`; skipped when AI failed (`ai_failed`). |
| **Dashboard Scan History Store** | Process-local `deque` & `dict` (`backend/api/routes/analysis.py`) | `scan_id` (`scan_<12hex>`) | Process lifetime, max `200` items | Powers `GET /api/v1/history`, `/history/{scan_id}`, `/status/{scan_id}`, and `/verdict/{scan_id}`. **Process-local only—cleared on backend restart and NOT stored in Firestore.** |

---

## 16. Technology Stack

| Component | Technologies & Libraries (from manifests) |
|---|---|
| **Backend API** | Python (`3.14.6` verified in `.venv`), FastAPI `0.141.1`, Uvicorn `0.54.0`, Pydantic `2.13.5`, `python-dotenv` `1.2.3` |
| **Machine Learning** | `xgboost` `3.4.1`, `catboost` `1.2.10`, `scikit-learn` `1.9.1`, `pandas` `3.0.6`, `numpy` `2.5.3`, `joblib` `1.6.0`, `tldextract` `5.3.2` |
| **Telemetry & Integrations** | `python-whois` `0.9.6`, `ddgs` `9.16.1`, `dnspython` `2.8.0`, `firebase_admin` `7.7.0`, Python stdlib `ssl`, `socket`, `urllib` |
| **Local AI** | Ollama REST API (`/api/chat`, `/api/tags`) |
| **Web Frontend** | React `19.3.1`, TypeScript `~7.0.2`, Vite `8.3.5`, Tailwind CSS `4.3.3`, React Router `7.18.5`, `lucide-react` `1.65.0`, `framer-motion` / `motion`, `oxlint` `1.89.0` |
| **Chrome Extension** | Chrome Manifest V3, React `18.3.1`, TypeScript `5.7.3`, Vite `6.2.0`, `esbuild`, Tailwind CSS `4.0.0`, `lucide-react` `1.16.0` |
| **Testing** | `pytest` `9.1.1`, `httpx` `0.28.1` |

---

## 17. Repository Structure

Only genuinely present files and directories are shown below (excluding build outputs, virtual environments, and `node_modules`).

```text
Aegis/
├── .gitignore
├── README.md
├── catboost_info/                         # Local CatBoost training logs generated during training runs
├── backend/
│   ├── .env.example                       # Backend environment variable template
│   ├── .gitignore
│   ├── README.md
│   ├── main.py                            # Uvicorn entrypoint (loads api.app:app on 127.0.0.1:8000)
│   ├── requirements.txt                   # Pinned Python dependencies
│   ├── aegis_engine/
│   │   ├── __init__.py
│   │   ├── decision_engine.py             # SAFE / SUSPICIOUS / MALICIOUS thresholds & reason builder
│   │   ├── engine.py                      # AegisEngine multi-tier orchestrator & emergency fallback
│   │   ├── exceptions.py
│   │   ├── pipeline.py                    # AnalysisPipeline wrapper
│   │   └── risk_scorer.py                 # SIGNAL_WEIGHTS and authoritative risk score fusion
│   ├── api/
│   │   ├── __init__.py
│   │   ├── app.py                         # FastAPI factory, dotenv loading, Ollama warm-up lifespan
│   │   ├── dependencies.py                # Singleton get_aegis_engine()
│   │   ├── errors.py                      # Structured JSON error handlers
│   │   ├── middleware.py                  # CORS, RequestId, SecurityHeaders, RateLimit middlewares
│   │   ├── routes/
│   │   │   ├── __init__.py
│   │   │   ├── analysis.py                # /analyze, /analyze-url, /analyze-batch, /history, /verdict, /decisions
│   │   │   └── health.py                  # /, /health, /ready, /api/v1/health, /api/v1/ready
│   │   └── schemas/
│   │       ├── __init__.py
│   │       ├── analysis.py                # Pydantic request/response contracts
│   │       └── health.py
│   ├── cache/
│   │   ├── __init__.py
│   │   ├── cache_policy.py                # Default 3600s TTL & 1000 max entries
│   │   └── memory_cache.py                # Thread-safe LRU MemoryCache
│   ├── config/
│   │   ├── allowlist.txt                  # Intentionally empty (zero static allowlists)
│   │   └── blocklist.txt                  # Empty by default; optional blocked domains
│   ├── cyber_analysis/
│   │   ├── __init__.py
│   │   ├── models.py                      # AnalyzerResult, SecuritySignal, CyberAnalysisResult
│   │   ├── orchestrator.py                # Two-phase parallel CyberOrchestrator
│   │   ├── resilience.py                  # Re-exports circuit breakers & retries
│   │   ├── ssrf.py                        # Private/loopback/metadata IP & hostname validation
│   │   ├── dns/analyzer.py                # Socket DNS A/AAAA & direct-IP check
│   │   ├── http/analyzer.py               # Read-only HTTP status/header fetch (bounded bytes)
│   │   ├── redirects/analyzer.py          # Hop-by-hop HEAD/range-GET redirect & downgrade audit
│   │   ├── tls/analyzer.py                # SSL/TLS certificate & expiry verification
│   │   └── threat_intel/
│   │       ├── __init__.py
│   │       ├── base.py
│   │       ├── brand_lookalike.py         # Stub returning None (LLM handles brand spoofing)
│   │       ├── local_intel.py             # Blocklist + restricted TLDs + VirusTotal + Safe Browsing
│   │       └── official_domains.py        # Restricted institutional TLD catalog & regexes
│   ├── cybersec_tools/
│   │   ├── resilience.py                  # CircuitBreaker & exponential-backoff retry_with_backoff
│   │   └── reputation/
│   │       ├── rdap.py                    # ICANN RDAP + python-whois fallback client
│   │       ├── safe_browsing.py           # Google Safe Browsing v4 client
│   │       ├── virustotal.py              # VirusTotal v3 client
│   │       └── web_history.py             # DuckDuckGo (ddgs) 3-query web footprint client
│   ├── firebase/
│   │   ├── __init__.py
│   │   ├── firebase_config.py             # Admin SDK / ADC client setup
│   │   └── firestore.py                   # 30-day FirebaseDomainStore (Admin SDK + REST fallback)
│   ├── local_ai/
│   │   ├── __init__.py
│   │   ├── analyzer.py                    # LocalAIAnalyzer coordinator
│   │   ├── client.py
│   │   ├── config.py                      # AIConfig & env defaults
│   │   ├── exceptions.py
│   │   ├── models.py                      # AIStatus, AIAnalysisResult, AIContext
│   │   ├── parser.py                      # JSON extraction, verdict normalization, score clamping
│   │   ├── prompts.py                     # 4-section evidence prompt & SYSTEM_PROMPT
│   │   └── providers/
│   │       ├── __init__.py
│   │       ├── base.py
│   │       ├── fake.py                    # FakeLocalAIProvider for deterministic tests
│   │       └── ollama.py                  # OllamaProvider (/api/chat JSON Schema, warm_up)
│   ├── ml_model/
│   │   ├── __init__.py
│   │   ├── data/feedback_dataset.csv      # Continuous-learning LLM override samples
│   │   ├── exceptions.py
│   │   ├── existing_model/
│   │   │   ├── metrics.json               # XGBoost V6 test split metrics
│   │   │   ├── phishguard_xgb_v6.joblib   # Serialized XGBoost V6 artifact (51 -> 32 features)
│   │   │   └── selected_features.json     # Legacy 24-feature list from train_v2.py
│   │   ├── feature_extractor.py           # URL canonicalization, tldextract decomposition, 51+3 features
│   │   ├── feedback_logger.py             # Thread-safe override logger
│   │   ├── model_loader.py                # Conditional CatBoost (.cbm) or XGBoost (.joblib) loader
│   │   ├── predictor.py                   # predict_url() inference wrapper
│   │   └── retrain_catboost.py            # CLI script for weighted CatBoost retraining
│   └── tests/                             # 22 pytest modules + smoke_test.py
│
├── frontend/
│   ├── .env.example
│   ├── .gitignore
│   ├── .oxlintrc.json
│   ├── README.md
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json / tsconfig.app.json / tsconfig.node.json
│   ├── vite.config.ts                     # Dev server on 127.0.0.1:3000
│   ├── public/                            # Emblems, wave backgrounds, AVIF/WebP assets
│   └── src/
│       ├── App.tsx / main.tsx / index.css / App.css
│       ├── config/env.ts                  # VITE_API_BASE_URL, timeout, health check interval
│       ├── services/api-client.ts         # Typed REST client for /api/v1/*
│       ├── types/api.ts
│       ├── lib/utils.ts
│       ├── components/                    # common/, evidence/ThreatReport.tsx, home/, layout/, scanner/, ui/, verdict/VerdictCard.tsx
│       └── pages/                         # Home, ScanResultPage, HistoryPage, HistoryDetailPage, SettingsPage, CoveragePrivacyPage, NotFoundPage
│
└── extension/
    ├── .gitignore
    ├── README.md
    ├── generate-icons.js
    ├── manifest.json                      # MV3 manifest (source)
    ├── public/manifest.json               # MV3 manifest copied into dist/
    ├── interstitial.html / popup.html
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts                     # Builds popup, interstitial, background.js + esbuild IIFE content scripts
    ├── public/                            # Icons & wave assets
    └── src/
        ├── background/
        │   ├── navigation-state.ts        # VerificationRecord store (90s pending, 120s/60s auth TTL)
        │   └── service-worker.ts          # webNavigation gateway, 30d local cache, message router
        ├── content/
        │   ├── gmail-guard.ts             # Gmail link scanning & anchor spoofing check
        │   ├── navigation-guard.ts        # document_start CHECK_APPROVAL & frontend postMessage bridge
        │   └── search-guard.ts            # Google SERP organic link badge injector
        ├── interstitial/                  # Interstitial.tsx, main.tsx (legacy/standalone page)
        ├── popup/                         # Popup.tsx, main.tsx
        ├── services/api-client.ts         # ExtensionApiClient
        ├── shared/
        │   ├── monochrome-tag.ts          # Shadow DOM pills, tooltips, and analysis popovers
        │   └── url-canonicalizer.ts       # Client-side domain & shortener canonicalization
        ├── styles/extension.css
        └── types/extension.ts
```

> Note: A few zero-byte placeholder files remain in the workspace (`backend/cybersec_tools/reputation/phishtank.py`, `backend/cybersec_tools/webpage/*`, `backend/cybersec_tools/dns/*`, `backend/cybersec_tools/http/*`, `backend/local_model/*`, `backend/firebase/logger.py`, `backend/api/routes.py`, `backend/api/schemas.py`, `backend/browser_extension/*`) and are excluded from active feature descriptions.

---

## 18. Prerequisites

- **Python**: `3.10+` (`3.14.6` verified in `backend/.venv`)
- **Node.js & npm**: Node.js `v20+` and npm `v10+` (`v26.3.1` / npm `12.0.2` verified)
- **Google Chrome** (or Chromium-based browser supporting Manifest V3 unpacked extensions)
- **Ollama** *(optional but recommended for LLM adjudication and brand impersonation detection)*: [https://ollama.com](https://ollama.com)

---

## 19. Local Installation Instructions

```bash
git clone https://github.com/3bin-05/Aegis.git
cd Aegis
```

Follow the environment configuration and component setup sections below to configure `backend/`, `frontend/`, `extension/`, and `Ollama`.

---

## 20. Environment Variable Configuration

Create `backend/.env` from `backend/.env.example` (`api/app.py` loads `backend/.env` via `load_dotenv(..., override=True)` on startup) and optionally `frontend/.env` from `frontend/.env.example`.

### Backend Variables (`backend/.env`)

| Variable | Code Default | `.env.example` | Description |
|---|---|---|---|
| `AEGIS_API_HOST` | `127.0.0.1` | `127.0.0.1` | Uvicorn bind host (`main.py`) |
| `AEGIS_API_PORT` | `8000` | `8000` | Uvicorn bind port (`main.py`) |
| `AEGIS_SAFE_THRESHOLD` | `30` | `30` | Upper exclusive bound for `SAFE` (`0–29`) |
| `AEGIS_CRITICAL_THRESHOLD` | `70` | `70` | Lower inclusive bound for `MALICIOUS` (`70–100`) |
| `AEGIS_CACHE_TTL_SECONDS` | `3600` | `3600` | In-memory `MemoryCache` TTL in seconds |
| `AEGIS_CACHE_MAX_ENTRIES` | `1000` | *(unset)* | Max entries in `MemoryCache` before LRU eviction |
| `AEGIS_CYBER_ANALYSIS_ENABLED` | `false` (`AegisEngine`) | `true` | Enable `CyberOrchestrator` live checks |
| `AEGIS_DNS_TIMEOUT` | `3.0` | `2.0` | DNS lookup timeout (seconds) |
| `AEGIS_HTTP_TIMEOUT` | `5.0` | `3.0` | HTTP inspection timeout (seconds) |
| `AEGIS_TLS_TIMEOUT` | `4.0` | `3.0` | TLS handshake timeout (seconds) |
| `AEGIS_REDIRECT_TIMEOUT` | `5.0` | `2.0` | Per-hop redirect inspection timeout (seconds) |
| `AEGIS_MAX_REDIRECTS` | `5` | `5` | Max redirect hops followed |
| `AEGIS_MAX_RESPONSE_BYTES` | `102400` | `1048576` | Max bytes read in `HTTPAnalyzer` |
| `AEGIS_EXTERNAL_API_TIMEOUT` | `3.0` | `3.0` | Timeout for VirusTotal, Safe Browsing, RDAP, DuckDuckGo |
| `AEGIS_RATE_LIMIT_PER_MIN` | `180` | `180` | Per-IP POST requests/minute on analysis routes |
| `AEGIS_CORS_ORIGINS` | Localhost origins | `chrome-extension://*,...` | Comma-separated allowed origins (`chrome-extension://*` is filtered; extension regex handles 32-char IDs) |
| `AEGIS_EXTENSION_ID` | `""` | *(unset)* | Optional 32-char Chrome extension ID to pin CORS |
| `AEGIS_MAX_URL_LENGTH` | `8192` | `8192` | Max accepted URL string length |
| `AEGIS_AI_ENABLED` | `false` (`AegisEngine` / `app.py`), `true` (`AIConfig`) | `true` | Enable local LLM adjudication |
| `AEGIS_AI_PROVIDER` | `ollama` | `ollama` | Local AI provider name |
| `AEGIS_AI_MODEL` | `qwen3:4b-instruct` | `qwen3:4b-instruct` | Ollama model tag (`gemma4:e4b` optional) |
| `AEGIS_AI_BASE_URL` | `http://127.0.0.1:11434` | `http://127.0.0.1:11434` | Ollama server base URL |
| `AEGIS_AI_TIMEOUT` | `15.0` | `8.0` | Ollama `/api/chat` timeout (seconds) |
| `AEGIS_AI_TEMPERATURE` | `0.0` | `0` | Sampling temperature |
| `AEGIS_AI_MAX_TOKENS` | `350` | `300` | Ollama `num_predict` token limit |
| `AEGIS_AI_NUM_CTX` | `4096` | *(unset)* | Context window (`OllamaProvider` enforces `max(4096, num_ctx)`) |
| `AEGIS_AI_KEEP_ALIVE` | `-1` | *(unset)* | Ollama VRAM retention (`-1` keeps model pinned) |
| `AEGIS_AI_MAX_FINDINGS` | `8` | `5` | Max findings/signals retained from AI JSON |
| `AEGIS_AI_MAX_TEXT_LENGTH` | `1500` | `500` | Max character length per parsed AI string field |
| `AEGIS_FEEDBACK_CONFIDENCE_THRESHOLD` | `0.85` | `0.85` | Min LLM confidence required to log an override |
| `AEGIS_FEEDBACK_CSV_PATH` | `backend/ml_model/data/feedback_dataset.csv` | `ml_model/data/feedback_dataset.csv` | Path to feedback CSV |
| `VIRUSTOTAL_API_KEY` | `""` | `""` | Optional VirusTotal v3 API key |
| `GOOGLE_SAFE_BROWSING_API_KEY` | `""` | `""` | Optional Google Safe Browsing v4 API key |
| `FIREBASE_PROJECT_ID` | `""` | `""` | Optional GCP/Firebase project ID |
| `FIREBASE_API_KEY` | `""` | *(unset)* | Optional Firebase Web API key for REST Firestore fallback |
| `FIREBASE_CREDENTIALS_PATH` | `""` | `""` | Path to service-account JSON (or `GOOGLE_APPLICATION_CREDENTIALS`) |

> Note: `AEGIS_THREAT_INTEL_ENABLED`, `AEGIS_ML_HIGH_CERTAINTY_MALICIOUS_MIN`, `AEGIS_ENVIRONMENT`, and `PHISHTANK_API_KEY` appear in `backend/.env.example`, and `AEGIS_ML_HIGH_CERTAINTY_SAFE_MAX` is read in `engine.py`, but none of them currently gate runtime execution paths.

### Frontend Variables (`frontend/.env`)

| Variable | Default | Description |
|---|---|---|
| `VITE_API_BASE_URL` | `http://127.0.0.1:8000` (or `http://localhost:8000`) | Backend API base URL |
| `VITE_API_TIMEOUT_MS` | `30000` | Request timeout in milliseconds |
| `VITE_HEALTH_CHECK_INTERVAL_MS` | `20000` | Navbar health poll interval in milliseconds |

---

## 21. Backend Setup

```powershell
# Windows PowerShell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe main.py
```

```bash
# macOS / Linux
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python main.py
```

Backend URLs:
- API Base: `http://127.0.0.1:8000`
- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`
- Health Diagnostics: `http://127.0.0.1:8000/api/v1/health`

---

## 22. Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

The Vite dev server binds to `http://127.0.0.1:3000` (`frontend/vite.config.ts`). Production build and lint:

```bash
npm run build
npm run lint
```

---

## 23. Browser Extension Build and Installation

```bash
cd extension
npm install
npm run build
```

This compiles `popup`, `interstitial`, `background.js`, and standalone IIFE content scripts (`navigation-guard.js`, `search-guard.js`, `gmail-guard.js`) into `extension/dist/`.

To load into Google Chrome:
1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `Aegis/extension/dist`.
4. Click the AEGIS toolbar icon to verify backend connectivity (`http://127.0.0.1:8000`) or adjust the backend API URL in the popup settings.

---

## 24. Ollama Setup

1. Install and start Ollama (`http://127.0.0.1:11434`).
2. Pull the configured default model, or optionally pull Gemma 4 E4B:

```bash
# Default model configured in AEGIS
ollama pull qwen3:4b-instruct

# Optional recommended alternative
ollama pull gemma4:e4b
```

3. Configure `backend/.env`:

```env
AEGIS_AI_ENABLED=true
AEGIS_AI_PROVIDER=ollama
AEGIS_AI_MODEL=gemma4:e4b
AEGIS_AI_BASE_URL=http://127.0.0.1:11434
```

4. Restart the backend and inspect `GET /api/v1/health` to confirm `subsystems.ollama.online` and `model_available` are `true`.

---

## 25. API Documentation

Implemented endpoints in `backend/api/routes/`:

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Service welcome index and endpoint links |
| `GET` | `/health`, `/api/v1/health` | Subsystem diagnostics (`ml_model`, `firebase`, `ollama`) and circuit breaker states |
| `GET` | `/ready`, `/api/v1/ready` | Readiness check (`ml_model`, `cyber_analysis`, `local_ai`) |
| `POST` | `/api/v1/analyze` *(aliases: `/api/v1/analyze-url`, `/api/analyze`)* | Analyze a single URL (`AnalyzeRequest` -> `AnalyzeResponse`) |
| `POST` | `/api/v1/analyze-batch` *(aliases: `/api/v1/analyze/batch`, `/api/analyze-batch`)* | Batch analyze up to 25 URLs (`BatchAnalyzeRequest` -> `BatchAnalyzeResponse`) with domain deduplication, Firestore `batchGet`, and up to 5 concurrent workers |
| `GET` | `/api/v1/history` | List recent in-memory scans (max 200, process-local) |
| `GET` | `/api/v1/history/{scan_id}` | Retrieve full `AnalyzeResponse` for a recent `scan_id` |
| `GET` | `/api/v1/status/{scan_id}` | Check process-local scan completion status |
| `GET` | `/api/v1/verdict/{scan_id}` | Retrieve `AnalyzeResponse` by `scan_id` |
| `POST` | `/api/v1/decisions` | Log user `PROCEED` / `CANCEL` override decision |

> **Schema Description Note**: `backend/api/schemas/analysis.py` returns `SAFE`, `SUSPICIOUS`, or `MALICIOUS` via `ClassificationEnum`, and dynamically reports the loaded `model_version` (e.g., `xgboost_v6` or `catboost_v1`), though two legacy OpenAPI `Field` description strings in `analysis.py` still mention `CRITICAL` and `"Active XGBoost model version"`.

---

## 26. Testing Instructions

Run the backend test suite (`22` test files in `backend/tests/`) using the backend virtual environment:

```powershell
# Windows PowerShell (from backend/)
.\.venv\Scripts\pytest
```

```bash
# macOS / Linux (from backend/)
pytest
```

Frontend verification (from `frontend/`):

```bash
npm run build
npm run lint
```

Extension TypeScript + bundle check (from `extension/`):

```bash
npm run build
```

---

## 27. Security and Privacy Considerations

- **No Guaranteed Protection**: AEGIS is a multi-signal risk assessment tool; it does not provide 100% detection accuracy or guaranteed protection against all phishing, malware, or social-engineering attacks.
- **Zero Client Secrets**: Third-party API keys and Firebase service credentials reside strictly in `backend/.env` and server environment variables—never in `frontend/` or `extension/`.
- **SSRF Controls**: `cyber_analysis/ssrf.py` blocks loopback, RFC1918 private, link-local, cloud metadata (`169.254.169.254`, `metadata.google.internal`), and restricted internal suffixes before HTTP, TLS, and each redirect hop.
- **Rate Limiting & Security Headers**: `middleware.py` enforces per-IP sliding-window rate limiting (`AEGIS_RATE_LIMIT_PER_MIN`, default `180/min`) on analysis POST routes and attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
- **No Telemetry Harvesting**: Only analyzed URLs and client source identifiers (`dashboard`, `chrome_extension`, `search_guard`, `gmail_guard`) are sent to the backend.

---

## 28. Current Limitations

- **False Positives & False Negatives**: Offline XGBoost V6 evaluation recorded `39` false positives and `440` false negatives across `128,726` test URLs; real-world accuracy varies with novel phishing tactics and live telemetry availability.
- **Domain-Level Canonicalization**: Standard non-shortener URLs are canonicalized to `scheme://host[:port]` (`canonicalize_domain_target`), so different paths on the same domain share a single cache key and verdict. Path-specific phishing hosted on compromised or multi-tenant sites (not in `SHORT`) will not be evaluated per-path once the host is cached.
- **30-Day Verdict Freshness**: Cached `SAFE` verdicts in `chrome.storage.local` and Firestore remain valid for up to `30` days (`active_model_version` matching), during which a previously benign domain could be compromised.
- **Missing vs. Low-Risk Reputation Data**: Missing API keys (`missing_api_key`), VirusTotal `not_in_dataset` (`404`), RDAP `not_found`, or degraded/timed-out providers indicate **absence of data**, not confirmed safety.
- **Domain-Registration Privacy Redaction**: Many registrars redact `registrant_org` under GDPR/WHOIS privacy rules (`privacy_redacted: true`), limiting organization-based brand verification.
- **Local LLM Hallucination & Override Risks**: A 4B local model (`qwen3:4b-instruct` or `gemma4:e4b`) can misinterpret noisy DuckDuckGo snippets, hallucinate entity relationships, or assign overly high/low confidence scores, altering both the final verdict and `feedback_dataset.csv`.
- **External Service Dependencies**: RDAP (`rdap.org`), WHOIS servers, DuckDuckGo (`ddgs`), VirusTotal, Google Safe Browsing, and Firebase Firestore are subject to network latency, rate limits, and availability.
- **Browser Extension Coverage**: `Navigation Guard` only intercepts HTTP/HTTPS main-frame navigations (`frameId === 0`), excluding `chrome://`, `file://`, iframes, and `localhost:3000/5173/8000`; `SearchGuard` targets listed Google domains; `Gmail Guard` targets `mail.google.com` only.
- **Process-Local History**: `/api/v1/history` stores at most 200 items in memory and resets on backend restart.
- **Unimplemented Placeholders**: PhishTank runtime lookups (`phishtank.py`) and static HTML/form/iframe analyzers (`cybersec_tools/webpage/*`) are empty placeholders.

---

## 29. Future Development Roadmap

- Resolve `MODEL_VERSION` cache-key handling in `AegisEngine` and `/analyze-batch` so switching between `xgboost_v6` and `catboost_v1` dynamically invalidates stale cached verdicts.
- Add persistent database/Firestore backing for `/api/v1/history` if cross-restart audit logs are required.
- Add human-in-the-loop review and automated benchmark validation before promoting `feedback_dataset.csv` overrides into production CatBoost weights.
- Consider per-path hashing or selective deep-path inspection for high-risk multi-tenant hosting/paste platforms beyond the current 37 URL shorteners.
- Clean up legacy zero-byte placeholder modules (`cybersec_tools/webpage/*`, `phishtank.py`, `local_model/*`) and stale `selected_features.json` / schema docstring references.
