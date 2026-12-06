# Charlotte (CRX Security Workbench) — Project State (v0.3 Phase 3A Complete)

## 1. Current Status & Verification
- **Stable Production Release:** **`v0.2.0`** tagged on `main` (`Rahul-xd/crx-security-workbench`, GitHub **Template repository** enabled; prior baseline tagged `v0.1.0`).
- **Active Branch & Milestone:** `v0.3-changes` — **v0.3 Phase 3A Complete & Verified** (`schemaVersion: "0.3.0"`)
- **Completed Milestones & Phases:**
  - Architecture design & 7-point adversarial pre-build audit
  - **v0.1.0 (Batches 1–3):** Dual-mode Vite scaffold, pure JS engine, handshake-guarded Web Worker RPC, Zustand v5 store, React 19 + CodeMirror 6 3-pane UI, GitHub Actions CI/CD
  - **v0.2.0 (Phases A–D):** Priority-Grouped Explorer + Core Custom selection, `safeStorage.js`, `vendorAndEntropy.js` (Trojan vendor API check), unpacked folder ingestion, 4-tier `astNormalizer.js` (`astring` + `lightFormatJs`) + canonical/raw viewer, MV3 `declarativeNetRequest` static ruleset auditor, Worker-backed Global Search, custom dark CodeMirror `Ctrl+F`, category-grouped Sinks drawer, persisted pointer-capture splitters, analyst shortcuts, and chunked Gemini XML exporter + `ExportModal.jsx` + `fflate.zipSync` multi-part `.zip`
  - **v0.3 Phase 3A (Batches 3A1–3A2):** Rebranded to **Charlotte** (`index.html`, geometric `"C"`-shield SVG favicon/logo, PWA manifest, `charlotte-offline.html` release artifact, `TopBar.jsx` `v0.3.0`), offline reactive `urlClassifier.js` + Watchlist/Whitelist manager drawer (`charlotte-url-lists.json` import/export) + `TemplateLiteral` URL extraction + boilerplate-filtered threat-sorted XML URLs, `permissionApiMap.js` + clickable Manifest Permission audit pills with core-JS/DNR usage counts, non-starving `200+` per-file Global Search with collapsible file cards and 4-hit previews, Explorer `>= 50 KB` size badges, and Deep Deobfuscate UI polish
- **Verified Working In All 3 Modes:**
  - `npm run dev` (local Vite dev server)
  - `npm run build:pwa` + `npm run preview` (primary HTTPS Static PWA in `dist/`)
  - `npm run build:offline` (air-gapped single-file HTML in `dist-offline/index.html` opened directly via `file://` with 0 CSP errors, green `Worker` badge, and working `.txt`/`.zip`/`charlotte-url-lists.json` downloads + Watchlist/Whitelist persistence)
- **Next Up:**
  - **Phase 3B:** Install `vitest`, build `tests/engine.test.js` security fixture suite, wire `npm test` into `.github/workflows/deploy.yml`, and implement **Multi-Hop Flow Chain Stitching** (`CS_MAIN → CS_ISOLATED → SW`) using `handlerStartLine`/`handlerEndLine` containment in `flowLinker.js`, `TriagePanel.jsx`, and `xmlExporter.js`.
  - **Phase 3C:** Install `eslint-scope` + `eslint-visitor-keys` and add lazy on-demand `INDEX_SYMBOLS` worker RPC (`<= 1.2 MB`, strict-only AST, 1–3 file LRU) powering same-file **`Ctrl+Click` Go-to-Definition** and **Find References** in `CodeViewer.jsx`.

---

## 2. How the Source Code Works (Plain-English Reading Guide)

Think of **Charlotte** as **four clean, isolated layers**—you never have to hold all files in your head at once:

1. **Utilities (`src/utils/`):** Browser-safe helpers (`safeStorage.js` wraps `localStorage` under the `crx_wb_` prefix so locked-down `file://` profiles never throw `SecurityError` and all `v0.2` settings carry over seamlessly).
2. **The Brain (`src/engine/`):** 100% pure JavaScript with zero React and zero DOM/HTML APIs. Give it an archive (`ArrayBuffer`) or unpacked folder entries, and it returns a plain JSON object called `AnalysisReport` (`schemaVersion: "0.3.0"`).
3. **The Bridge (`src/worker/` + `src/store/`):**
   - `src/worker/` runs the Brain in a background browser thread (**Web Worker**) so Chrome never freezes, keeps a stateful cache (`packageCache`) of the open package in RAM for instant single-file re-scans (`NORMALIZE_FILE`, `FORCE_SCAN_FILE`) and non-starving cross-file search (`SEARCH_FILES`), and mirrors the exact same cache in chunked main-thread fallback mode if `file://` blocks Blob workers.
   - `src/store/useWorkbenchStore.js` is the app's single **shared memory board** (Zustand v5). Every UI panel reads from and writes to this store.
4. **The Screen (`src/components/` + `src/App.jsx`):** Thin React 19 UI panels that display whatever sits in `useWorkbenchStore`, linked by resizable splitters and global analyst shortcuts.

### What Happens When You Drop a `.crx`, `.zip`, or Unpacked Folder (Step-by-Step Trace)
1. **`App.jsx`** catches the drop or file/folder picker selection.
   - For `.crx`/`.zip`: calls `analyzeFile(file)` in **`useWorkbenchStore.js`**.
   - For unpacked folders: walks directories with a full `readEntries()` loop (bypassing Chromium's 100-entry cap), skips `.git/` and `node_modules/`, reads only the first 16 bytes of binary/WASM files (`file.slice(0, 16)`), and calls `analyzeFolderFiles(descriptors, folderName)`.
2. **`useWorkbenchStore.js`** forwards the bytes/descriptors + persisted `ignoreGlobs` to **`workerClient.js`**.
3. **`workerClient.js`** runs a 1.5s `PING`/`PONG` handshake with **`analysisWorker.js`**, then transfers `ArrayBuffer`s zero-copy via `ANALYZE` or `ANALYZE_FOLDER`. (If `file://` blocks workers, it runs `runPipeline()` on the main thread with `yieldToMain: true`.)
4. **`runPipeline.js`** executes the engine stages in order:
   - **`crxUnpacker.js`**: Unpacks CRX3/CRX2/ZIP (or normalizes folder descriptors), computes SHA-256 (Web Crypto with pure-JS fallback), enforces ZIP-bomb ceilings, strips UTF-8 BOMs and single top-level wrapper folders, and records binary/WASM magic hex bytes without UTF-8 decoding binaries.
   - **`manifestAuditor.js`**: Parses `manifest.json` (tolerating JSONC comments/trailing commas or degrading gracefully to `{}`), pretty-prints it so manifest findings point to exact line numbers, resolves `_locales` `__MSG_*__` names, tags file execution contexts (`SW`, `CS_ISOLATED`, `CS_MAIN`, `UI`, `SANDBOX`, `WAR`), follows HTML `<script src>`, flags risky permissions/CSPs/overrides, records declared entrypoints, and runs `auditDnrRulesets()` to pre-format (up to `512 KB` / `2,000` rules) and audit MV3 `declarativeNetRequest` static JSON rulesets.
   - **`vendorAndEntropy.js`**: Classifies every file for vendor libraries, locales, metadata, lockfiles, repeated generated chunks, custom ignore globs, Shannon entropy (JS > `5.7`), obfuscation patterns (`_0x...`, hex/unicode runs, `fromCharCode`, `eval+atob`), active-capability **Trojan vendor APIs**, and assigns one of the 5 priority groups (`manifest_dnr`, `core_scripts`, `pages_styles`, `vendor`, `noise_assets`).
   - **`astNormalizer.js`**: Normalizes custom JS under 4 tiered budgets before AST scanning—Tier 1A (`<= 350 KB`, `1.5 MB` cumulative cap) runs strict `acorn` + bottom-up static deobfuscation + `astring` (applied only when minified or transforms fired, preserving comments on clean files); Tier 1B (`350 KB–1.2 MB`) runs O(N) `lightFormatJs` on minified files; Tier 2 (`1.2–2.5 MB`) scans raw with an on-demand **Format File** button; Tier 3 (`> 2.5 MB` or vendor/locale/meta) skips auto-AST with an on-demand **Force AST Scan** button. Original untouched source stays in `file.rawContent` while canonical text lives in `file.content`.
   - **`astAnalyzer.js`**: Extracts external URLs from CSS files into `cssUrls`, and runs Acorn (+ `acorn-loose` + regex fallback) on canonical `file.content` so all line numbers align 1:1 with the formatted viewer. Extracts sinks, messaging bridges (filtering out `port.postMessage`/`worker.postMessage` noise and recording receiver `handlerStartLine`/`handlerEndLine`), string + `TemplateLiteral` URLs (all kept for reactive `urlClassifier.js` triage), and dynamic `executeScript`/`offscreen` contexts.
   - **`permissionApiMap.js` + `flowLinker.js`**: Computes core-JS + static-DNR usage counts per declared permission (`metadata.permissionUsage`), finalizes manifest entrypoint cross-check statuses (`INCLUDED`/`SKIPPED`/`MISSING`), links cross-context flows (`CRITICAL`–`INFO`), and sorts findings.
5. **`analysisWorker.js`** builds `packageCache` via `createPackageCacheFromReport()` and returns `AnalysisReport` to **`useWorkbenchStore.js`**, which applies **Core Custom** selection, estimates Gemini tokens via **`xmlExporter.js`**, and opens `manifest.json`.
6. **Live Worker Operations, Reactive URL Triage & Lazy Export (Zero Re-Unpack):**
   - Clicking **Deep Deobfuscate (AST)**, **Format File**, or **Force AST Scan** sends `NORMALIZE_FILE` or `FORCE_SCAN_FILE`, mutating only that file inside `packageCache` and returning a compact `FILE_UPDATED` delta (including refreshed `permissionUsage`).
   - Running a **Global Search** (`Ctrl+Shift+F`) or clicking any **Manifest Permission Pill** sends `SEARCH_FILES` to **`globalSearch.js`** inside the worker, scanning **every** file in scope (per-file count capped at `200+`, `18` previews/file, `1,000` stored previews total).
   - **`urlClassifier.js`** runs reactively via `useMemo` inside `TriagePanel.jsx` (and inside `xmlExporter.js`) with strict precedence: **User Watchlist (`threat`) > User Whitelist (`safe`) > Built-in generic rules**—so adding/importing Watchlist or Whitelist domains updates Threat badges and sorting immediately with zero re-parse.
   - Opening **Export Bundle** lazily runs `exportChunkedGeminiXml()` inside **`ExportModal.jsx`**, building priority-ordered, line-numbered, media-Base64-stripped, boilerplate-URL-filtered XML chunks with optional Gemini review prompt prependers and `fflate.zipSync` multi-part `.zip` packaging.
7. **The 3 Resizable UI Panes Render:**
   - **`TopBar.jsx`**: **Charlotte** geometric `"C"`-shield brand + `v0.3.0`, **Open ▾** menu (`.CRX/.ZIP`, Unpacked Folder, Close Extension), metadata/format/`sha256`/Worker pills, green/amber/red token budget pill, smart **Copy XML** shortcut, and **Export Bundle** modal trigger.
   - **`PackageExplorer.jsx`**: 5 priority-ordered sections (`Manifest & DNR` → `Core Scripts` → `Pages & Styles` → `Vendor` [collapsed] → `Locales, Metadata & Assets` [collapsed]), inline file size badges (`>= 50 KB`, amber `>= 250 KB`), Trojan Vendor alert with `+ Include`, context filter chips, tri-state master checkbox, and collapsible **Rules** drawer.
   - **`CodeViewer.jsx`**: Read-only CodeMirror 6 viewer with custom dark `Ctrl+F` (`X / Y` counter), compact **`Sinks: N ▾`** category-grouped drawer + `[` / `]` stepper, **Formatted vs. Raw Original** toggle, `Deobf N` breakdown badge, scoped on-demand action controls, ultra-long-line wrap guard, `Compartment` Wrap toggle, `Copy File`, and `BinaryForensicCard`.
   - **`TriagePanel.jsx`**: Manifest Surface (clickable Permission audit pills with usage counts/`implicit` tags, clickable **DNR** pill, collapsible **Entrypoints** cross-check) and 4 tabs: **Flows** (with `This File` toggle), **Findings** (with severity filters), **URLs** (reactive Threat-first classifier, `Hide Safe`, bold hostnames, click-to-copy threat safety, inline **Watchlist / Whitelist** JSON manager), and **Search** (Permission Audit banner, `Collapse All / Expand All`, collapsible file cards with `200+` badges & 4-hit preview toggle).

### Recommended Order to Read the Codebase (Easiest → Deepest)
1. **`index.html` → `src/main.jsx` → `src/utils/safeStorage.js` → `src/App.jsx`** (boot, splitters, shortcuts, drag-and-drop & folder traversal).
2. **`src/store/useWorkbenchStore.js`** (all app state, Core Custom selection logic, delta merges, Watchlist/Whitelist state, permission audit bridge, global search state, persisted pane widths & export options).
3. **`src/engine/runPipeline.js`** (the master step-by-step checklist and single-file rescan/cache rebuilders).
4. **`src/engine/crxUnpacker.js` → `vendorAndEntropy.js` → `manifestAuditor.js` → `urlClassifier.js` → `permissionApiMap.js` → `globalSearch.js` → `flowLinker.js` → `xmlExporter.js`** (clean, self-contained engine modules).
5. **`src/engine/astNormalizer.js` → `src/engine/astAnalyzer.js`** (deepest engine logic: AST deobfuscation, `lightFormatJs`, `postMessage` disambiguation, sinks, and bridge extraction).
6. **`src/worker/analysisWorker.js` → `src/worker/workerClient.js` → `vite.config.js`** (background threading, stateful delta/search cache, and dual PWA/offline builds).
7. **`src/components/TopBar.jsx` → `ExportModal.jsx` → `PackageExplorer.jsx` → `TriagePanel.jsx` → `CodeViewer.jsx`** (`CodeViewer.jsx` and `TriagePanel.jsx` are the richest UI files).

---

## 3. Project Origin, Field Tests & Architectural Decisions

### Original Prototype & Pre-Build Audit
- **Discarded Prototype (`crx-reviewer.html`):** Early single-file HTML using CDN UMD scripts over `file://`. Replaced with a single modular Vite + React codebase compiling into two isolated outputs:
  1. **Primary (`npm run build:pwa`):** HTTPS Static PWA hosted on GitHub Pages with Workbox offline caching.
  2. **Air-Gapped Backup (`npm run build:offline`):** Single-file `dist-offline/index.html` (`charlotte-offline.html` on rolling Release) via `vite-plugin-singlefile` for direct `file://` double-click on locked-down Chromebooks.
- **Pre-Build Audit Fixes (Baked In):** Native Promise RPC (`workerClient.js`, no Comlink), mode-specific post-bundle CSP (`connect-src 'self'` for PWA; `connect-src 'none'` + auto-hashed `script-src 'sha256-...'` for offline HTML), pure-JS SHA-256 fallback on opaque `file://` origins, and strict-only AST transforms (never pass `acorn-loose` ASTs into `astring` or `eslint-scope`).

### v0.1.0 & v0.2.0 Field Tests & Locked `v0.3` Decisions
- **v0.1.0 Field Test (Tampermonkey v5.5.1 over `file://`) + Legacy Tool Audit:** Drove all four `v0.2.0` phases (Priority Explorer, 4-tier AST normalizer, DNR auditor, custom `Ctrl+F`, global search, chunked XML + `fflate.zipSync`).
- **v0.2.0 Field Test (Video Download Helper, Volume Master, Gemini cloud chat) + URL Bookmarklet Audit → Locked `v0.3` Architecture:**
  - **Charlotte Rebrand:** Rebranded UI, PWA manifest, inline `"C"`-shield SVG, and offline release artifact (`charlotte-offline.html`) while keeping the GitHub repo slug and `crx_wb_` storage prefix untouched for zero broken URLs or lost settings.
  - **Offline-Only URL Forensics & Public-Repo Hygiene:** Integrated generic threat/category heuristics (webhooks, Telegram bots, raw IPv4, exfil paths, remote JS/CDNs, crypto/finance/gambling[strict boundaries + tailwind excluded]/adult, XML namespaces, unencrypted HTTP) while skipping live DNS-over-HTTPS lookups (respecting `connect-src 'none'`) and keeping internal campaign watchlists out of the public repo (imported locally via `{ watchlist, whitelist }` JSON).
  - **Honest Permission Usage Mapping:** Marked behavioral permissions (`activeTab`, `unlimitedStorage`, `background`) as `implicit`, combined static DNR rules + JS calls for `declarativeNetRequest`, mapped web-platform APIs (`geolocation`, `clipboardRead`/`Write`), and added a 1-click **"Search All Files (incl. Vendor)"** escape hatch.
  - **Non-Starving Search:** Replaced the `500`-match early stop with full-scope file scanning, `200+` per-file counting cap, `18` previews/file, `1,000` global preview cap, collapsible file cards, and 4-hit previews.
  - **Intentional `v0.3` Trims & Guards:** Dropped inline CodeMirror `Decoration.widget` flow pills (risk of line-height jitter / measure loops; gutter markers + `This File` filter cover this cleanly); require `handlerStartLine`/`handlerEndLine` containment for Phase 3B multi-hop flow stitching; use lazy on-demand `INDEX_SYMBOLS` worker RPC (not initial load) for Phase 3C `eslint-scope`.

---

## 4. Environment, Git/CI & Locked Stack
- **Dev Machine:** Windows PowerShell — `C:\Users\potta.rahul\Desktop\crx-security-workbench`
- **Runtime:** Node `v26.14.0`, npm `11.21.3` (requires Node >= 20.19.0 for Vite 8)
- **GitHub Repo:** `https://github.com/Rahul-xd/crx-security-workbench` (Public, **Template repository** enabled)
  - **Live PWA:** `https://rahul-xd.github.io/crx-security-workbench/`
  - **Rolling Offline HTML:** `offline-latest` release (`charlotte-offline.html` once `v0.3` merges to `main`; currently `crx-workbench-offline.html` on `v0.2.0`)
  - **Branches / Tags:** `main` (`v0.2.0`), tags `v0.1.0` & `v0.2.0`, `v0.3-changes` (active dev — Phase 3A complete)
- **Production Dependencies (`package.json`):**
  - UI & State: `react` ^19.3.1, `react-dom` ^19.3.1, `zustand` ^5.1.0, `lucide-react` ^1.88.0
  - Editor: `codemirror` ^6.0.2, `@codemirror/view` ^6.44.0, `@codemirror/state` ^6.7.6, `@codemirror/commands` ^6.11.2, `@codemirror/language` ^6.13.1, `@codemirror/search` ^6.7.3, `@codemirror/theme-one-dark` ^6.1.3, `@codemirror/lang-javascript` ^6.2.5, `@codemirror/lang-json` ^6.0.2, `@codemirror/lang-html` ^6.4.12, `@codemirror/lang-css` ^6.3.1
  - Engine: `fflate` ^0.8.2, `acorn` ^8.15.0, `acorn-walk` ^8.3.4, `acorn-loose` ^8.4.0, `astring` *(Phase 3C adds `eslint-scope` + `eslint-visitor-keys`)*
- **Dev Dependencies:**
  - `vite` ^8.4.0, `@vitejs/plugin-react` ^6.3.0, `tailwindcss` ^4.3.5, `@tailwindcss/vite` ^4.3.5, `vite-plugin-pwa` ^2.0.0, `vite-plugin-singlefile` ^2.3.4 *(Phase 3B adds `vitest`)*
- **npm Scripts:** `dev` (`vite`), `build:pwa` (`vite build --mode pwa`), `build:offline` (`vite build --mode offline`), `preview` (`vite preview --outDir dist`)

---

## 5. Locked Architecture Rules & Guardrails
1. **Zero Exfiltration & Anti-XSS:** 100% client-side execution in browser RAM. Never use `dangerouslySetInnerHTML` or `innerHTML`. Never make live network/DoH calls (`connect-src 'none'` in offline mode).
2. **Mode-Isolated Dual Builds (`vite.config.js`):**
   - `pwa` mode: `VitePWA` (`injectRegister: "script"`), `worker.format: "es"`, `dist/`, CSP `script-src 'self'`, `connect-src 'self'`, `worker-src 'self' blob:`, `manifest-src 'self'`.
   - `offline` mode: `viteSingleFile`, `worker.format: "iife"`, `dist-offline/`, strips `<link rel="manifest">`, CSP `script-src 'sha256-...'`, `connect-src 'none'`, `worker-src blob:`.
3. **Worker Virtual Module & Stateful Cache Parity:** `virtual:analysis-worker` resolves to `/src/worker/analysisWorker.js?worker` (dev/pwa) and `?worker&inline` (offline). `workerClient.js` enforces a 1.5s `PING`/`PONG` handshake before zero-copy transfer, falls back cleanly on blocked `file://` environments, and mirrors `packageCache`, `FILE_UPDATED` (including `permissionUsage`), `SEARCH_FILES`, and `CLOSE_PACKAGE` identically in both modes.
4. **Offline CSP Script-Tag Safety:** Never put a raw literal closing script tag inside any JS string, regex, or comment so `modeCspPlugin`'s regex never terminates early during `build:offline`.
5. **Strict-Only AST Transforms:** Never pass `acorn-loose` ASTs into `astring` or `eslint-scope`; guard recursive AST walks with `MAX_TRANSFORM_DEPTH = 500`, reject NUL/non-printable `atob`/`fromCharCode` payloads, and guard numeric-literal member expressions (`123["toString"]`).
6. **URL Forensics & Public Repo Hygiene:** Never commit internal/campaign watchlists to Git. Keep `urlClassifier.js` reactive with strict precedence (`Watchlist > Whitelist > Built-in generic rules`) and dotless substring support (`!rule.includes(".")`).
7. **Allowlist-Only Media Base64 Stripping:** `stripMediaBase64` strips only `image/*`, `font/*`, `audio/*`, `video/*`, and `application/font-*` data URIs (`>= 200` chars); never strips JS, HTML, or `octet-stream`.
8. **Safe Persistence (`safeStorage.js`):** All `localStorage` reads/writes use `crx_wb_` prefix with `try/catch` and an in-memory fallback for restricted `file://` profiles.
9. **UI-Free Engine Layer:** `src/engine/` must stay 100% free of React and DOM imports.
10. **Zustand v5 + React 19 Selector Stability:** Subscribe with atomic selectors (`useWorkbenchStore((s) => s.field)`) or `useShallow`; precompute derived objects (`tokenStats`) inside store mutations.
11. **CodeMirror 6, Modal & Explorer State Safety:** Clamp AST lines to `[1, doc.lines]`, deduplicate/sort ascending before `RangeSetBuilder`, destroy `EditorView` cleanly on unmount/mode swap, track `{ file, viewMode }` in `loadedDocRef` and last scrolled nonce in `lastScrolledNonceRef`, debounce `Ctrl+F` counting `120 ms` on docs `> 100 KB` (cap `1000+`), pause wrap on lines > 4,000 chars, isolate modal keyboard events in capture phase (`ExportModal`), and manage collapsible Explorer sections via React state.
12. **CodeMirror CSS Contract (`src/index.css`):** `.cm-sink-line`, `.cm-critical-line`, `.cm-jump-line`, `.cm-sink-gutter`, `.cm-sink-dot`, `.cm-sink-dot-critical`.

---

## 6. Complete File Tree & Module Exports

### Root, CI & Styles
- `.gitignore` — Excludes `node_modules/`, `dist/`, `dist-offline/`, `.vite/`, `*.log`, `crx-workbench-offline.html`, `charlotte-offline.html`, `*.crx`, `*.zip`, `*_gemini_bundle.txt`, `.env*`, OS clutter.
- `.github/workflows/deploy.yml` — Auto-builds & deploys GitHub Pages PWA + uploads `charlotte-offline.html` to rolling `offline-latest` GitHub Release on pushes to `main`.
- `PROJECT_STATE.md`, `package.json`, `vite.config.js` (Charlotte PWA manifest + post-order CSP), `index.html` (Charlotte title + geometric `"C"`-shield SVG favicon), `src/index.css`.

### Browser Utilities
- `src/utils/safeStorage.js`
  - `isLocalStorageAvailable()`, `storageGet(key, fallback?)`, `storageSet(key, value)`, `storageRemove(key)`, `storageGetJson(key, fallback?)`, `storageSetJson(key, value)`

### Pure Analysis Engine & Worker RPC
- `src/engine/crxUnpacker.js`
  - `UNPACK_LIMITS`, `sha256Hex`, `stripBom`, `isTextExtension`, `stripCommonWrapperDir`, `unpackCrx`, `prepareFolderEntries`
- `src/engine/vendorAndEntropy.js`
  - `DEFAULT_IGNORE_GLOBS`, `isMetaPath`, `isLocalePath`, `isVendorDirPath`, `isVendorFilePath`, `detectRepeatedChunkPaths`, `computeShannonEntropy`, `detectObfuscation`, `detectTrojanApis`, `parseIgnoreGlobs`, `matchesIgnoreGlobs`, `classifyFile`, `assignPriorityGroup`
- `src/engine/manifestAuditor.js`
  - `normalizePath`, `resolveRelativePath`, `parseAndFormatManifest`, `findManifestKeyLine`, `auditDnrRulesets` (512 KB / 2,000-rule auto-pretty cap), `resolveLocaleMessage`, `propagateHtmlScriptContexts`, `auditManifest`
- `src/engine/urlClassifier.js`
  - `URL_CATEGORY_PRIORITY`, `parseUrlParts`, `splitUrlForDisplay`, `normalizeDomainRule`, `parseDomainListInput`, `classifyUrl`, `isXmlNamespaceBoilerplate`, `classifyUrls`
- `src/engine/permissionApiMap.js`
  - `getPermissionRule(permission)`, `computePermissionUsageCounts(permissions, files, dnrSummary)`
- `src/engine/astNormalizer.js`
  - `isMinifiedJs`, `hasUltraLongLine`, `normalizeJavaScriptTier1A`, `lightFormatJs`, `formatJson`, `formatHtmlOrCss`
- `src/engine/astAnalyzer.js`
  - `analyzeJavaScriptFile` (extracts string + `TemplateLiteral` URLs, keeps safe URLs for `urlClassifier.js`, records `handlerStartLine`/`handlerEndLine` on receiver endpoints), `extractUrlsFromCss`
- `src/engine/globalSearch.js`
  - `SEARCH_LIMITS` (`MAX_COUNT_PER_FILE: 200`, `MAX_HITS_PER_FILE: 18`, `MAX_STORED_PREVIEWS: 1000`, `MAX_PREVIEW_CHARS: 180`)
  - `searchCachedFiles(files, options)` — non-starving scan across every file in scope returning `{ query, scope, totalMatches, storedPreviews, matchedFileCount, scannedFileCount, truncated, hasCappedFileCounts, groups, durationMs }`
- `src/engine/flowLinker.js`
  - `linkCrossContextFlows(endpoints)` *(Phase 3B adds multi-hop flow chain stitching)*
- `src/engine/xmlExporter.js`
  - `GEMINI_PROMPT_PRESETS`, `GEMINI_PROMPT_PRESET_LIST`, `stripMediaBase64`, `estimateTokens`, `estimateSelectedTokens`, `exportChunkedGeminiXml` (accepts `watchlist`/`whitelist`, filters XML boilerplate, sorts/tags URLs), `exportGeminiXml`, `buildExportZipBytes`
- `src/engine/runPipeline.js`
  - `FORMAT_TIER_LIMITS`, `runPipeline`, `createPackageCacheFromReport`, `normalizeAndRescanFile` (emits 0-transform notice on manual `deep-ast`), `forceScanFile`, `rebuildDerivedPackageData` (recomputes `permissionUsage`)
- `src/worker/analysisWorker.js` — `PING`, `CLOSE_PACKAGE`, `ANALYZE`, `ANALYZE_FOLDER`, `NORMALIZE_FILE`, `FORCE_SCAN_FILE`, `SEARCH_FILES`.
- `src/worker/workerClient.js` — `analyzePackage`, `analyzeFolder`, `normalizeFileInPackage`, `forceScanFileInPackage`, `searchFilesInPackage`, `closePackage`, `getFallbackCachedPackage`, `terminateAnalysisWorker`.

### Store & 3-Pane Workbench UI
- `src/store/useWorkbenchStore.js`
  - Exports: `useWorkbenchStore`, `DEFAULT_SELECTION_RULES`, `DEFAULT_EXPORT_OPTIONS`, `PANE_WIDTH_LIMITS`, `DEFAULT_GLOBAL_SEARCH_OPTIONS`
  - State includes: `urlWatchlist`, `urlWhitelist`, `hideSafeUrls`, `activePermissionAudit` alongside all `v0.2` state.
  - Actions include: `addWatchlistRule`, `removeWatchlistRule`, `addWhitelistRule`, `removeWhitelistRule`, `importDomainLists`, `clearDomainList`, `setHideSafeUrls`, `toggleHideSafeUrls`, `auditPermission`, `clearPermissionAudit`.
- `src/main.jsx` — React 19 `StrictMode` root mount.
- `src/App.jsx` — Resizable 3-pane workbench shell (`pointerCapture` splitters, drag-and-drop archives + unpacked folders, analyst keyboard shortcuts).
- `src/components/TopBar.jsx` — **Charlotte** geometric `"C"`-shield SVG + `v0.3.0` badge, Open menu, metadata/Worker pills, token pill, smart Copy XML, Export Bundle (`<ExportModal />`).
- `src/components/ExportModal.jsx` — Lazy-mounted chunked XML export modal with capture-phase keyboard isolation, prompt presets, 60K-char preview, per-part Copy, `.txt`/`.zip` download.
- `src/components/PackageExplorer.jsx` — 5 priority-ordered React-state sections, inline file size badges (`>= 50 KB`, amber `>= 250 KB`), Trojan Vendor banner, Rules drawer, context chips, tri-state master checkbox.
- `src/components/CodeViewer.jsx` — Read-only CodeMirror 6 viewer with custom dark `Ctrl+F`, category-grouped Sinks drawer + `[`/`]` stepper, Formatted/Raw toggle, enriched `Deobf N` badge, scoped Deep Deobfuscate button, ultra-long-line wrap guard, `Compartment` Wrap toggle, Copy File, `BinaryForensicCard`.
- `src/components/TriagePanel.jsx` — Manifest Surface (clickable Permission audit pills with counts/`implicit` markers, DNR pill, Entrypoints cross-check) + 4 tabs: **Flows** (`This File`), **Findings**, **URLs** (reactive classifier, `Hide Safe`, bold hostnames, threat click-to-copy, Watchlist/Whitelist JSON manager), and **Search** (Permission Audit banner, `Collapse All / Expand All`, collapsible file cards with `200+` caps & 4-hit preview toggle).

---

## 7. Data Contract (`AnalysisReport` — `schemaVersion: "0.3.0"`)
- `schemaVersion`: `"0.3.0"`
- `runtime`: `"worker" | "main-thread-fallback"`
- `metadata`: `{ fileName, format ("CRX3"|"CRX2"|"ZIP"|"FOLDER"), sha256, packageBytes, strippedWrapperDir, manifestParseStatus, name, rawName, description, version, manifestVersion, defaultLocale, permissions[], optionalPermissions[], hostPermissions[], optionalHostPermissions[], externallyConnectable, chromeSettingsOverrides, contentScriptMatches[], dnrRulePaths[], manifestEntrypoints[], dnrSummary, permissionUsage }`
  - `permissionUsage[perm]`: `{ permission, count, jsCount, fileCount, dnrStaticRules, isImplicit, implicitReason, regexPattern }`
- `manifest`: raw parsed `manifest.json` object (or `{}`)
- `files[]`: `{ path, isBinary, isWasm, bytes, compressedBytes, magicHex, content, rawContent, skippedReason, contexts[], parseMode, formatTier, normalizationMode, deobfuscationStats, isMinified, forceScanned, sinks[], isVendor, isLocale, isMeta, isIgnoredByGlob, noiseReason, entropy, highEntropy, isObfuscated, obfuscationReasons[], hasTrojanApi, trojanMatches[], priorityGroup }`
- `endpoints[]`: `{ id, file, line, column, context, channel, role, api, keys[], nearbySinks[], handlerStartLine, handlerEndLine, snippet }`
- `flows[]`: `{ id, channel, key, risk, reason, sender, receiver }`
- `findings[]`: `{ id, severity, ruleId, file, line, context, message }`
- `urls[]` & `cssUrls[]`: `{ url, file, line, context }` (classified reactively by `urlClassifier.js`)
- `stats`: `{ totalEntries, textFiles, binaryFiles, wasmFiles, vendorFiles, localeFiles, trojanVendorFiles, obfuscatedFiles, jsFilesParsed, looseFallbacks, skippedOversizedJs, skippedVendorJs, tier1AFiles, tier1BFiles, tier2Files, tier3Files, normalizedFiles, forceScannedFiles, cssUrlCount, dnrRulesets, dnrTotalRules, durationMs }`

---

## 8. Errors, Issues & All Manual Fixes Log

### Setup, Environment & CI Issues Resolved
- **PowerShell script policy:** Enabled local npm scripts via `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`.
- **`npm audit` 4 moderate warnings (`glob` / `minimatch`):** Build-time only inside `vite-plugin-pwa` → `workbox-build`. **Never run `npm audit fix --force`** (downgrading `vite-plugin-pwa` breaks Vite 8).
- **GitHub Pages setup:** Enabled **Settings → Pages → Source: GitHub Actions**.

### Manual Code Fixes Applied (Do Not Revert)
1. **`src/index.css`:** Fixed malformed `- {` selector to `* {` for Tailwind CSS v4.
2. **`vite.config.js` (`modeCspPlugin`):** Changed `generateBundle` to `generateBundle: { order: "post", handler(...) }` so SHA-256 hashing runs *after* `vite-plugin-singlefile`.
3. **`vite.config.js` (`analysisWorkerVirtualPlugin`):** Switched virtual worker import to root-relative `"/src/worker/analysisWorker.js"` to avoid Windows `C:/` URL-scheme errors.
4. **`src/engine/astAnalyzer.js` (`window.postMessage` detection):** Handled normalized `"postMessage"` and hardened with `isWindowPostMessageCall()`.
5. **`src/components/CodeViewer.jsx` (stale file on 2nd upload):** Tracked `{ file, viewMode }` by object reference in `loadedDocRef`.
6. **`src/store/useWorkbenchStore.js` (stale jump highlight):** `setActivePath()` clears `jumpTarget: null` and resets `activeViewMode: "canonical"`.
7. **`src/components/TopBar.jsx` / `ExportModal.jsx` / `TriagePanel.jsx` (`file://` downloads):** Delayed `URL.revokeObjectURL(url)` (`1500 ms`) for Chromebook `file://` download reliability.
8. **`src/engine/vendorAndEntropy.js` & `src/engine/runPipeline.js`:** Raised `HIGH_ENTROPY_THRESHOLD` to `5.7` and scoped high-entropy findings strictly to non-vendor/non-locale/non-meta JS files.
9. **`src/components/PackageExplorer.jsx` (`<details>` snap-shut bug):** Replaced controlled native `<details open={...}>` with React `useState` (`openSections` + `FolderGroup`).
10. **`src/store/useWorkbenchStore.js` (live glob re-grouping):** Recomputed `priorityGroup` via `assignPriorityGroup` inside `setIgnoreGlobs()`.
11. **`src/engine/runPipeline.js` (Tier 1A comment preservation):** Applied `astring` output in Tier 1A only when `file.isMinified || transformCount > 0`.
12. **`src/engine/astNormalizer.js` (numeric literal member access guard):** Excluded numeric-literal objects from bracket-property unwrapping.
13. **`src/components/CodeViewer.jsx` (wrap toggle re-scroll bug):** Added `lastScrolledNonceRef` tracking `jumpTarget.nonce`.
14. **`src/engine/manifestAuditor.js` (giant DNR ruleset RAM guard):** Capped automatic DNR JSON pretty-printing at `<= 512 KB` and `<= 2,000` rules.
15. **`src/App.jsx` (`[` / `]` sink stepping focus trap):** Split `isFormInputElement` vs. `isInsideCodeMirror` so `[`, `]`, and `/` work inside read-only CodeMirror while `↑`/`↓`/`Space` stay native.
16. **`src/engine/xmlExporter.js` (throwaway string allocation):** Replaced `estimateTokens("x".repeat(totalChars))` with `Math.ceil(totalChars / CHARS_PER_TOKEN)`.
17. **`.github/workflows/deploy.yml` (YAML/Action versions):** Preserved working action tags and indentation; updated only the rolling release upload artifact to `charlotte-offline.html`.
18. **`src/worker/workerClient.js` (Worker/fallback parity):** Forwarded `permissionUsage: msg.permissionUsage` in the `FILE_UPDATED` worker resolver.
19. **`src/engine/urlClassifier.js` (dotless watchlist entries):** Added `else if (!rule.includes("."))` substring matching in `matchesCustomRuleList()` so dotless watchlist rules (e.g., `"rbxtools-st"`) match cleanly.

---

## 9. Unified Milestone Roadmap
- **v0.1.0 (Complete & Tagged):** Working vertical slice verified across `dev`, `build:pwa`, and `build:offline` (`file://`).
- **v0.2.0 (Complete & Tagged):** Priority Explorer, 4-tier AST normalizer, MV3 DNR auditor, Global Search, custom `Ctrl+F`, Sinks drawer, splitters, shortcuts, and chunked Gemini XML exporter + `ExportModal.jsx`.
- **v0.3 (Active on `v0.3-changes`):**
  - **Phase 3A (Complete & Verified):** **Charlotte** rebrand, offline reactive `urlClassifier.js` + Watchlist/Whitelist JSON manager + `TemplateLiteral` URLs, clickable Manifest Permission audit pills (`permissionApiMap.js`), non-starving `200+` Global Search UI, Explorer `>= 50 KB` size badges, and Deep Deobfuscate UI polish.
  - **Phase 3B (Next Up):** Vitest security fixture suite (`tests/engine.test.js`) + CI test gate in `.github/workflows/deploy.yml`, plus **Multi-Hop Flow Chain Stitching** (`CS_MAIN → CS_ISOLATED → SW`) using `handlerStartLine`/`handlerEndLine` containment in `flowLinker.js`, `TriagePanel.jsx`, and `xmlExporter.js`.
  - **Phase 3C:** `eslint-scope` + `eslint-visitor-keys` via lazy on-demand `INDEX_SYMBOLS` worker RPC (`<= 1.2 MB`, strict-only AST, 1–3 file LRU) powering same-file **`Ctrl+Click` Go-to-Definition** and **Find References** in `CodeViewer.jsx`.
  - *(Dropped intentionally: inline CodeMirror `Decoration.widget` flow pills.)*
- **v1.0:** `@replit/codemirror-minimap` risk ticks, lazy image/SVG previews with pixel dimensions in `BinaryForensicCard`, optional Light/Dark theme switcher.

---

## 10. Complete Change Log
- **2026-12-05 — Architecture & v0.1.0:** Dual-mode Vite PWA + offline HTML architecture; vertical slice verified across all 3 modes, tagged `v0.1.0`, GitHub Actions CI/CD live.
- **2026-12-06 — v0.2.0 (Phases A–D):** Delivered Priority Explorer, 4-tier AST normalizer, MV3 DNR auditor, custom `Ctrl+F`, Global Search, splitters, shortcuts, and chunked Gemini XML exporter + `ExportModal.jsx`; merged to `main` and tagged `v0.2.0`.
- **2026-12-06 — v0.3 Phase 3A Complete (Batches 3A1–3A2):** Rebranded to **Charlotte** (`v0.3.0`, `charlotte-offline.html`), built reactive offline `urlClassifier.js` + Watchlist/Whitelist manager + `TemplateLiteral` URL extraction, `permissionApiMap.js` + clickable manifest permission audit pills, non-starving `200+` collapsible Global Search, Explorer `>= 50 KB` size badges, and Deep Deobfuscate polish; applied Fixes #17–#19; verified cleanly across `dev`, `build:pwa`, and `build:offline` (`file://`).