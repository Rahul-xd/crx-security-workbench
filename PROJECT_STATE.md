# CRX Security Workbench — Project State (v0.2.0 Complete)

## 1. Current Status & Verification
- **Current Release:** **`v0.2.0` Complete & Verified** (merging `v0.2-changes` -> `main`, tagged `v0.2.0`)
- **Prior Baseline:** `v0.1.0` tagged on `main` (`Rahul-xd/crx-security-workbench`), configured as a GitHub **Template repository**, with GitHub Actions publishing both the live HTTPS PWA and a rolling standalone `crx-workbench-offline.html` Release.
- **Completed Milestones & Phases:**
  - Architecture design & 7-point adversarial pre-build audit
  - **v0.1.0 (Batches 1–3):** Full dual-mode Vite scaffold, pure JS engine, handshake-guarded Web Worker RPC, Zustand v5 store, React 19 + CodeMirror 6 3-pane UI, GitHub Actions CI/CD
  - **v0.1.0 Field Test & Legacy Tool Audit:** Tested on Tampermonkey v5.5.1 over `file://`; audited legacy `Extension Audit Packer` HTML tool and synthesized the unified 4-phase `v0.2` roadmap
  - **v0.2 Phase A (Batches A1–A2):** `safeStorage.js`, `vendorAndEntropy.js` (fingerprinting, entropy, obfuscation, Trojan vendor API detector, ignore globs), unpacked folder ingestion + BOM/wrapper stripping, JSONC-tolerant pre-formatted manifest auditor with entrypoint cross-check, `port.postMessage` false-positive filter + expanded sinks, stateful Worker/fallback cache (`ANALYZE_FOLDER`, `CLOSE_PACKAGE`), **Core Custom** default selection, and Priority-Grouped `PackageExplorer`
  - **v0.2 Phase B (Batches B1–B2):** Installed `astring`; built `astNormalizer.js` (Tier-1A strict Acorn bottom-up deobfuscator + `astring`, hardened O(N) `lightFormatJs`, JSON/HTML/CSS formatters), 4-tier memory/latency budgets in `runPipeline.js`, on-demand `NORMALIZE_FILE` / `FORCE_SCAN_FILE` Worker + fallback delta RPCs, and `CodeViewer.jsx` canonical `Formatted / Raw Original` toggle, `Deobf N` badge, ultra-long-line wrap guard, `Compartment` Wrap toggle, and `Copy File`
  - **v0.2 Phase C (Batches C1–C2):** MV3 `declarativeNetRequest` static JSON ruleset auditor (`auditDnrRulesets` with exact rule-line indexing + `512 KB`/`2,000`-rule auto-format guard), Worker-backed `globalSearch.js` (`SEARCH_FILES`), custom dark CodeMirror `Ctrl+F` (`createCustomSearchPanel` with debounced `1000+`-capped match counter), collapsible category-grouped Sinks drawer with `[` / `]` stepping, 4-tab `TriagePanel.jsx` (**Search** tab, `"This File"` Flows filter, **DNR Summary** pill, **Entrypoints** cross-check, **CSS-Sourced External URLs**), persisted pointer-capture pane splitters, and global analyst keyboard shortcuts
  - **v0.2 Phase D (Batches D1–D2):** Smart chunked Gemini XML exporter (`xmlExporter.js`: line-numbered CDATA-safe XML, `<file_inventory>`, `<manifest_audit>` + DNR summary, allowlist-only media Base64 stripping, 4 Gemini prompt presets, priority-ordered token-budgeted chunking, boundary-aware single-file splitting, `fflate.zipSync` multi-part `.zip` packager), persisted `exportOptions` in Zustand, lazy-mounted `ExportModal.jsx` (chunk breakdown, 60K-char safe preview, per-part Copy, `.txt`/`.zip` download, capture-phase keyboard isolation), and `TopBar.jsx` `v0.2.0` smart **Copy XML** / **Export Bundle** integration
- **Verified Working In All 3 Modes:**
  - `npm run dev` (local Vite dev server)
  - `npm run build:pwa` + `npm run preview` (primary HTTPS Static PWA in `dist/`)
  - `npm run build:offline` (air-gapped single-file HTML in `dist-offline/index.html` opened directly via `file://` with 0 CSP errors, green `Worker` badge, and working `.txt`/`.zip` downloads + clipboard copy)
- **Next Up:** Field-test `v0.2.0` on real Chrome Web Store extensions on the office Chromebook, then branch `v0.3-changes` for **`v0.3`** (`eslint-scope` + `eslint-visitor-keys`, `Ctrl+Click` Go-to-Definition / Find References, multi-hop flow chains, inline CodeMirror flow jump widgets, and Vitest security fixture suite).

---

## 2. How the Source Code Works (Plain-English Reading Guide)

Think of the codebase as **four clean, isolated layers**—you never have to hold all files in your head at once:

1. **Utilities (`src/utils/`):** Browser-safe helpers (`safeStorage.js` wraps `localStorage` so locked-down `file://` profiles never throw `SecurityError`).
2. **The Brain (`src/engine/`):** 100% pure JavaScript with zero React and zero DOM/HTML APIs. Give it an archive (`ArrayBuffer`) or unpacked folder entries, and it returns a plain JSON object called `AnalysisReport` (`schemaVersion: "0.2.0"`).
3. **The Bridge (`src/worker/` + `src/store/`):**
   - `src/worker/` runs the Brain in a background browser thread (**Web Worker**) so Chrome never freezes, keeps a stateful cache (`packageCache`) of the open package in RAM for instant single-file re-scans (`NORMALIZE_FILE`, `FORCE_SCAN_FILE`) and cross-file regex/literal search (`SEARCH_FILES`), and mirrors the exact same cache in chunked main-thread fallback mode if `file://` blocks Blob workers.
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
   - **`astAnalyzer.js`**: Extracts external URLs from CSS files into `cssUrls`, and runs Acorn (+ `acorn-loose` + regex fallback) on canonical `file.content` so all line numbers align 1:1 with the formatted viewer. Extracts sinks, messaging bridges (filtering out `port.postMessage`/`worker.postMessage` noise), URLs, and dynamic `executeScript`/`offscreen` contexts.
   - **`runPipeline.js` + `flowLinker.js`**: Propagates dynamic contexts back onto files/endpoints, finalizes manifest entrypoint cross-check statuses (`INCLUDED`/`SKIPPED`/`MISSING`), links 1-hop cross-context flows (`CRITICAL`–`INFO`), and sorts findings.
5. **`analysisWorker.js`** builds `packageCache` via `createPackageCacheFromReport()` and returns `AnalysisReport` to **`useWorkbenchStore.js`**, which applies **Core Custom** selection, estimates Gemini tokens via **`xmlExporter.js`**, and opens `manifest.json`.
6. **Live Worker Operations & Lazy Export (Zero Re-Unpack):**
   - Clicking **Deep Deobfuscate (AST)**, **Format File**, or **Force AST Scan** sends `NORMALIZE_FILE` or `FORCE_SCAN_FILE`, mutating only that file inside `packageCache` and returning a compact `FILE_UPDATED` delta.
   - Running a **Global Search** (`Ctrl+Shift+F`) sends `SEARCH_FILES` to **`globalSearch.js`** inside the worker, scanning canonical `file.content` in review priority order (capped at `500` total / `40` per file).
   - Opening **Export Bundle** (or clicking **Copy XML** on a multi-part bundle) lazily runs `exportChunkedGeminiXml()` inside **`ExportModal.jsx`**, building priority-ordered, line-numbered, media-Base64-stripped XML chunks with optional Gemini review prompt prependers and `fflate.zipSync` multi-part `.zip` packaging.
7. **The 3 Resizable UI Panes Render:**
   - **`TopBar.jsx`**: **Open ▾** menu (`.CRX/.ZIP`, Unpacked Folder, Close Extension), metadata/format/`sha256`/Worker pills, green/amber/red token budget pill, smart **Copy XML** shortcut, and **Export Bundle** modal trigger.
   - **`PackageExplorer.jsx`**: 5 priority-ordered sections (`Manifest & DNR` → `Core Scripts` → `Pages & Styles` → `Vendor` [collapsed] → `Locales, Metadata & Assets` [collapsed]), Trojan Vendor alert with `+ Include`, context filter chips, tri-state master checkbox, and collapsible **Rules** drawer.
   - **`CodeViewer.jsx`**: Read-only CodeMirror 6 viewer with custom dark `Ctrl+F` (`X / Y` counter), compact **`Sinks: N ▾`** category-grouped drawer + `[` / `]` stepper, **Formatted vs. Raw Original** toggle, `Deobf N` badge, on-demand action controls, ultra-long-line wrap guard, `Compartment` Wrap toggle, `Copy File`, and `BinaryForensicCard`.
   - **`TriagePanel.jsx`**: Manifest Surface (with clickable **DNR** pill + collapsible **Entrypoints** cross-check) and 4 tabs: **Flows** (with `This File` toggle), **Findings** (with severity filters), **URLs** (Code + **CSS-Sourced External URLs**), and **Search** (Worker-backed global search with safe JSX highlights).

### Recommended Order to Read the Codebase (Easiest → Deepest)
1. **`index.html` → `src/main.jsx` → `src/utils/safeStorage.js` → `src/App.jsx`** (boot, splitters, shortcuts, drag-and-drop & folder traversal).
2. **`src/store/useWorkbenchStore.js`** (all app state, Core Custom selection logic, delta merges, global search state, persisted pane widths & export options).
3. **`src/engine/runPipeline.js`** (the master step-by-step checklist and single-file rescan/cache rebuilders).
4. **`src/engine/crxUnpacker.js` → `vendorAndEntropy.js` → `manifestAuditor.js` → `globalSearch.js` → `flowLinker.js` → `xmlExporter.js`** (clean, self-contained engine modules).
5. **`src/engine/astNormalizer.js` → `src/engine/astAnalyzer.js`** (deepest engine logic: AST deobfuscation, `lightFormatJs`, `postMessage` disambiguation, sinks, and bridge extraction).
6. **`src/worker/analysisWorker.js` → `src/worker/workerClient.js` → `vite.config.js`** (background threading, stateful delta/search cache, and dual PWA/offline builds).
7. **`src/components/TopBar.jsx` → `ExportModal.jsx` → `PackageExplorer.jsx` → `TriagePanel.jsx` → `CodeViewer.jsx`** (`CodeViewer.jsx` is the most complex UI file due to CodeMirror 6's `StateField` decorations, custom search panel DOM, and `Compartment` reconfiguration).

---

## 3. Project Origin, Field Test & Architectural Decisions

### Original Prototype & Pre-Build Audit
- **Discarded Prototype (`crx-reviewer.html`):** Early single-file HTML using CDN UMD scripts (`ace-builds`, `fflate`, `acorn`) over `file://`. Replaced with a single modular Vite + React codebase compiling into two isolated outputs:
  1. **Primary (`npm run build:pwa`):** HTTPS Static PWA hosted on GitHub Pages with Workbox offline caching.
  2. **Air-Gapped Backup (`npm run build:offline`):** Single-file `dist-offline/index.html` via `vite-plugin-singlefile` for direct `file://` double-click on locked-down Chromebooks.
- **Pre-Build Audit Fixes (Baked In):**
  - Dropped `comlink` / `vite-plugin-comlink` (v3 dropped inline workers) in favor of native Promise RPC (`workerClient.js`).
  - Mode-specific CSP injected post-bundle (`connect-src 'self'` for PWA Workbox; `connect-src 'none'` + auto-hashed `script-src 'sha256-...'` for offline HTML).
  - Pure-JS SHA-256 fallback in `crxUnpacker.js` when `crypto.subtle` is absent on opaque `file://` origins.
  - Strict-only AST transforms: never pass `acorn-loose` ASTs into `astring` or `eslint-scope`.

### v0.1.0 Field Test Findings (Tampermonkey v5.5.1 over `file://`)
- Confirmed inline IIFE Blob worker boots cleanly over `file://` (green `Worker` badge, 0 CSP errors).
- Exposed 7 concrete friction points: alphabetical Explorer burying `manifest.json`/`background.js` under `_locales` (`~1.25M` tokens selected by default), unreadable minified `627 KB`/`690 KB` scripts, no `Ctrl+Click` symbol nav, clunky CodeMirror `Ctrl+F`, 59 noisy `INFO` wildcard flows from `port.postMessage` / `port2.postMessage`, giant single-file XML downloads, and an overcrowded 52-chip top Sinks ribbon.

### Legacy Tool Audit (`Extension Audit Packer`) & Locked v0.2 Decisions
- **Adopted into `v0.2.0`:** Active-capability Trojan vendor/locale API detector, expanded vendor/locale/lockfile/chunk/obfuscation heuristics, unpacked folder ingestion (`readEntries()` loop) + wrapper-dir & BOM stripping, tolerant pre-formatted `manifest.json` + entrypoint cross-check + extra manifest checks, skipped-CSS URL extraction, expanded AST sinks (`importScripts`, `setUninstallURL`, `navigator.clipboard`, `document.cookie`, `$.ajax`), hybrid `astring` + O(N) `lightFormatJs` formatter fallback, Selection Rules drawer + persistent ignore globs, line-numbered chunked XML with `<file_inventory>` + allowlist-only media Base64 stripping + `fflate.zipSync` multi-part `.zip` download, persisted pane splitters, and keyboard shortcuts.
- **Intentionally Left Behind:** Zero `innerHTML`, no custom DOM code viewer, no sequential `setTimeout` multi-file downloads (blocked on Chromebooks), no 2-pane collapse, no eager full-bundle rebuild on every checkbox toggle, and no legacy AMD `define()` scanner.
- **Locked 4-Tier Normalization Budgets (Implemented in Phase B):**
  - **Tier 1A (`<= 350 KB` custom JS, `1.5 MB` cumulative cap/package):** Strict `acorn` → bottom-up AST deobfuscation → `astring` (applied if minified or transforms fired, preserving comments on clean files) → `astAnalyzer.js`.
  - **Tier 1B (`350 KB – 1.2 MB` custom JS, or Tier-1A overflow):** Fast O(N) `lightFormatJs` if minified → single `acorn` parse, with 1-click **Deep Deobfuscate (AST)**.
  - **Tier 2 (`1.2 MB – 2.5 MB` custom JS):** Single-pass raw `acorn` + on-demand **Format File** (`NORMALIZE_FILE`).
  - **Tier 3 (`> 2.5 MB` or vendor/locale/meta):** Skipped auto-AST + Trojan/IOC scan + on-demand **Force AST Scan** (`FORCE_SCAN_FILE`).

---

## 4. Environment, Git/CI & Locked Stack
- **Dev Machine:** Windows PowerShell — `C:\Users\potta.rahul\Desktop\crx-security-workbench`
- **Runtime:** Node `v26.14.0`, npm `11.21.3` (requires Node >= 20.19.0 for Vite 8)
- **GitHub Repo:** `https://github.com/Rahul-xd/crx-security-workbench` (Public, **Template repository** enabled)
  - **Live PWA:** `https://rahul-xd.github.io/crx-security-workbench/`
  - **Rolling Offline HTML:** `https://github.com/Rahul-xd/crx-security-workbench/releases/download/offline-latest/crx-workbench-offline.html`
  - **Branches / Tags:** `main` (deployed `v0.2.0`), tags `v0.1.0` & `v0.2.0`, `v0.2-changes` (merged)
- **Production Dependencies (`package.json`):**
  - UI & State: `react` ^19.3.1, `react-dom` ^19.3.1, `zustand` ^5.1.0, `lucide-react` ^1.88.0
  - Editor: `codemirror` ^6.0.2, `@codemirror/view` ^6.44.0, `@codemirror/state` ^6.7.6, `@codemirror/commands` ^6.11.2, `@codemirror/language` ^6.13.1, `@codemirror/search` ^6.7.3, `@codemirror/theme-one-dark` ^6.1.3, `@codemirror/lang-javascript` ^6.2.5, `@codemirror/lang-json` ^6.0.2, `@codemirror/lang-html` ^6.4.12, `@codemirror/lang-css` ^6.3.1
  - Engine: `fflate` ^0.8.2, `acorn` ^8.15.0, `acorn-walk` ^8.3.4, `acorn-loose` ^8.4.0, `astring`
- **Dev Dependencies:**
  - `vite` ^8.4.0, `@vitejs/plugin-react` ^6.3.0, `tailwindcss` ^4.3.5, `@tailwindcss/vite` ^4.3.5, `vite-plugin-pwa` ^2.0.0, `vite-plugin-singlefile` ^2.3.4
- **npm Scripts:** `dev` (`vite`), `build:pwa` (`vite build --mode pwa`), `build:offline` (`vite build --mode offline`), `preview` (`vite preview --outDir dist`)

---

## 5. Locked Architecture Rules & Guardrails
1. **Zero Exfiltration & Anti-XSS:** 100% client-side execution in browser RAM. Never use `dangerouslySetInnerHTML` or `innerHTML` (custom CodeMirror search panel uses `document.createElement` + `textContent` exclusively).
2. **Mode-Isolated Dual Builds (`vite.config.js`):**
   - `pwa` mode: `VitePWA` (`injectRegister: "script"`), `worker.format: "es"`, `dist/`, CSP `script-src 'self'`, `connect-src 'self'`, `worker-src 'self' blob:`, `manifest-src 'self'`.
   - `offline` mode: `viteSingleFile`, `worker.format: "iife"`, `dist-offline/`, strips `<link rel="manifest">`, CSP `script-src 'sha256-...'`, `connect-src 'none'`, `worker-src blob:`.
3. **Worker Virtual Module & Stateful Delta/Search Cache:** `virtual:analysis-worker` resolves to `/src/worker/analysisWorker.js?worker` (dev/pwa) and `?worker&inline` (offline). `workerClient.js` enforces a 1.5s `PING`/`PONG` handshake before zero-copy transfer, falls back to chunked main-thread execution on blocked `file://` environments, and mirrors `packageCache` / `CLOSE_PACKAGE` / `FILE_UPDATED` / `SEARCH_FILES` identically in both worker and fallback modes.
4. **Offline CSP Script-Tag Safety:** Never put a raw literal closing script tag inside any JS string, regex, or comment (e.g., use `"scr" + "ipt"` in HTML parsers) so `modeCspPlugin`'s regex never terminates early during `build:offline`.
5. **Strict-Only AST Transforms:** Never pass `acorn-loose` ASTs into `astring` or `eslint-scope`; guard recursive AST walks with `MAX_TRANSFORM_DEPTH = 500`, reject NUL/non-printable `atob`/`fromCharCode` payloads, and guard numeric-literal member expressions (`123["toString"]`).
6. **Allowlist-Only Media Base64 Stripping:** `stripMediaBase64` strips only `image/*`, `font/*`, `audio/*`, `video/*`, and `application/font-*` data URIs (`>= 200` chars); never strips `text/javascript`, `application/javascript`, `text/html`, or `application/octet-stream`.
7. **Safe Persistence (`safeStorage.js`):** All `localStorage` reads/writes use `crx_wb_` prefix with `try/catch` and an in-memory fallback for restricted `file://` profiles. Never persist untrusted extension data.
8. **UI-Free Engine Layer:** `src/engine/` must stay 100% free of React and DOM imports.
9. **Zustand v5 + React 19 Selector Stability:** Subscribe with atomic selectors (`useWorkbenchStore((s) => s.field)`) or `useShallow`; precompute derived objects (`tokenStats`) inside store mutations.
10. **CodeMirror 6, Modal & Explorer State Safety:** Clamp AST lines to `[1, doc.lines]`, deduplicate/sort ascending before `RangeSetBuilder`, destroy `EditorView` cleanly on unmount/mode swap, track `{ file, viewMode }` in `loadedDocRef` and last scrolled nonce in `lastScrolledNonceRef`, debounce `Ctrl+F` counting `120 ms` on docs `> 100 KB` (cap `1000+`), pause wrap on lines > 4,000 chars, isolate modal keyboard events in capture phase (`ExportModal`), and manage collapsible Explorer sections via React state.
11. **CodeMirror CSS Contract (`src/index.css`):** `.cm-sink-line`, `.cm-critical-line`, `.cm-jump-line`, `.cm-sink-gutter`, `.cm-sink-dot`, `.cm-sink-dot-critical`.

---

## 6. Complete File Tree & Module Exports

### Root, CI & Styles
- `.gitignore` — Excludes `node_modules/`, `dist/`, `dist-offline/`, `.vite/`, `*.log`, `crx-workbench-offline.html`, `*.crx`, `*.zip`, `*_gemini_bundle.txt`, `.env*`, OS clutter.
- `.github/workflows/deploy.yml` — Auto-builds & deploys GitHub Pages PWA + uploads `crx-workbench-offline.html` to rolling `offline-latest` GitHub Release on pushes to `main`.
- `PROJECT_STATE.md` — Single source of truth for architecture, contracts, fixes, and reading guide.
- `package.json`, `vite.config.js`, `index.html`, `src/index.css`.

### Browser Utilities
- `src/utils/safeStorage.js`
  - `isLocalStorageAvailable()`, `storageGet(key, fallback?)`, `storageSet(key, value)`, `storageRemove(key)`, `storageGetJson(key, fallback?)`, `storageSetJson(key, value)`

### Pure Analysis Engine & Worker RPC
- `src/engine/crxUnpacker.js`
  - `UNPACK_LIMITS` (`10 MB` header, `80 MB` total unzipped, `5 MB` single text, `10 MB` binary magic cap, `10,000` entries)
  - `sha256Hex(bufferOrBytes)`, `stripBom(text)`, `isTextExtension(filePath)`, `stripCommonWrapperDir(entries)`
  - `unpackCrx(arrayBuffer)`, `prepareFolderEntries(rawFolderEntries)`
- `src/engine/vendorAndEntropy.js`
  - `DEFAULT_IGNORE_GLOBS` (`"*.map, _metadata/**, package-lock.json, yarn.lock, pnpm-lock.yaml"`)
  - `isMetaPath(path)`, `isLocalePath(path)`, `isVendorDirPath(path)`, `isVendorFilePath(path)`, `detectRepeatedChunkPaths(allPaths)`
  - `computeShannonEntropy(text)`, `detectObfuscation(text)`, `detectTrojanApis(content)`
  - `parseIgnoreGlobs(globInput)`, `matchesIgnoreGlobs(filePath, compiledGlobs)`
  - `classifyFile(entry, { repeatedChunkPaths, compiledGlobs })`, `assignPriorityGroup(file, dnrRuleSet)`
- `src/engine/manifestAuditor.js`
  - `normalizePath(rawPath)`, `resolveRelativePath(baseHtmlPath, refPath)`, `parseAndFormatManifest(rawContent)`, `findManifestKeyLine(formattedManifestText, topLevelKey, valueHint?)`
  - `auditDnrRulesets(dnrRulePaths, entriesOrMap)` → `{ findings, formattedPaths, dnrSummary }` (caps auto-pretty-print at `<= 512 KB` & `<= 2,000` rules)
  - `resolveLocaleMessage(rawValue, localeMessages)`, `propagateHtmlScriptContexts(htmlPath, htmlContent, contexts, contextMap)`, `auditManifest(manifest, rawEntries, formattedManifestText)`
- `src/engine/astNormalizer.js`
  - `isMinifiedJs(code)`, `hasUltraLongLine(code, threshold = 4000)`
  - `normalizeJavaScriptTier1A(rawCode)` → `{ ok, content, mode, stats, error }`
  - `lightFormatJs(rawSrc)`, `formatJson(rawCode)`, `formatHtmlOrCss(filePath, rawCode)`
- `src/engine/astAnalyzer.js`
  - `analyzeJavaScriptFile(filePath, code, primaryContext)`, `extractUrlsFromCss(filePath, cssContent, primaryContext)`
- `src/engine/globalSearch.js`
  - `SEARCH_LIMITS` (`MAX_TOTAL_MATCHES: 500`, `MAX_MATCHES_PER_FILE: 40`, `MAX_PREVIEW_CHARS: 180`)
  - `searchCachedFiles(files, options)` → `{ query, scope, totalMatches, matchedFileCount, scannedFileCount, truncated, groups, durationMs }`
- `src/engine/flowLinker.js`
  - `linkCrossContextFlows(endpoints)`
- `src/engine/xmlExporter.js`
  - `GEMINI_PROMPT_PRESETS`, `GEMINI_PROMPT_PRESET_LIST` (`"none"`, `"mv3_policy"`, `"malware_exfil"`, `"permission_review"`)
  - `stripMediaBase64(text)` → `{ text, strippedCount, savedChars }`
  - `estimateTokens(text)`, `estimateSelectedTokens(report, selectedPaths)`
  - `exportChunkedGeminiXml(report, options)` → `{ parts: [{ index, total, fileName, content, chars, approxTokens, filePaths[] }], totalChars, totalApproxTokens, strippedB64Count, baseFileName }`
  - `exportGeminiXml(report, options)`, `buildExportZipBytes(parts)` (`fflate.zipSync` level `1`)
- `src/engine/runPipeline.js`
  - `FORMAT_TIER_LIMITS` (`TIER_1A_MAX_BYTES: 350 KB`, `TIER_1A_CUMULATIVE_CAP: 1.5 MB`, `TIER_1B_MAX_BYTES: 1.2 MB`, `TIER_2_MAX_BYTES: 2.5 MB`)
  - `runPipeline(input, options)`, `createPackageCacheFromReport(report)`, `normalizeAndRescanFile(fileObj, mode = "auto")`, `forceScanFile(fileObj, { formatFirst = true })`, `rebuildDerivedPackageData(cache)`
- `src/worker/analysisWorker.js`
  - Handles `PING` -> `PONG`, `CLOSE_PACKAGE` -> `CLOSED`, `ANALYZE` & `ANALYZE_FOLDER` -> `PROGRESS`/`RESULT`/`ERROR`, `NORMALIZE_FILE` & `FORCE_SCAN_FILE` -> `FILE_UPDATED`/`ERROR`, `SEARCH_FILES` -> `SEARCH_RESULT`/`ERROR`; maintains `packageCache`.
- `src/worker/workerClient.js`
  - `analyzePackage(arrayBuffer, options)`, `analyzeFolder(entries, options)`, `normalizeFileInPackage(path, options)`, `forceScanFileInPackage(path, options)`, `searchFilesInPackage(options)`, `closePackage()`, `getFallbackCachedPackage()`, `terminateAnalysisWorker()`

### Store & 3-Pane Workbench UI
- `src/store/useWorkbenchStore.js`
  - Exports: `useWorkbenchStore`, `DEFAULT_SELECTION_RULES`, `DEFAULT_EXPORT_OPTIONS`, `PANE_WIDTH_LIMITS`, `DEFAULT_GLOBAL_SEARCH_OPTIONS`
  - State: `report`, `runtime`, `isAnalyzing`, `progress`, `error`, `selectedPaths`, `tokenStats`, `activePath`, `activeViewMode ("canonical"|"raw")`, `busyFilePath`, `fileActionNotice`, `wordWrap`, `jumpTarget`, `rightTab ("flows"|"findings"|"urls"|"search")`, `flowsThisFileOnly`, `fileFilter`, `contextFilter`, `includedOnly`, `ignoreGlobs`, `selectionRules`, `exportOptions`, `leftPaneWidth`, `rightPaneWidth`, `globalSearchQuery`, `globalSearchOptions`, `globalSearchResults`, `isSearching`, `globalSearchError`
  - Actions: `analyzeFile`, `analyzeFolderFiles`, `closeCurrentPackage`, `setError`, `clearError`, `clearFileActionNotice`, `setActivePath`, `setActiveViewMode`, `setWordWrap`, `toggleWordWrap`, `setLeftPaneWidth`, `setRightPaneWidth`, `resetPaneWidths`, `jumpToLocation`, `normalizeActiveFile`, `forceScanActiveFile`, `setRightTab`, `setFlowsThisFileOnly`, `toggleFlowsThisFileOnly`, `setGlobalSearchQuery`, `setGlobalSearchOptions`, `runGlobalSearch`, `clearGlobalSearch`, `setFileFilter`, `setContextFilter`, `setIncludedOnly`, `setIgnoreGlobs`, `updateSelectionRules`, `updateExportOptions`, `resetExportOptions`, `toggleFileSelection`, `setVisibleSelection`, `selectCoreCustom`, `selectFlowsAndFindings`, `selectAllText`, `selectNone`, `includeTrojanVendors`, `buildChunkedXmlBundle`, `buildXmlBundle`
- `src/main.jsx` — React 19 `StrictMode` root mount.
- `src/App.jsx` — Resizable 3-pane workbench shell (`pointerCapture` splitters persisted on `pointerup`, double-click reset), archive + unpacked-folder drag-and-drop (`readEntries()` loop, `file.slice(0, 16)`, `.git`/`node_modules` skip), global analyst shortcuts (`Ctrl+Shift+F`, `/`, `[`, `]`, `↑`/`↓`, `Space`, `Esc`), worker cleanup.
- `src/components/TopBar.jsx` — `v0.2.0` badge, **Open ▾** popover (`.CRX/.ZIP`, Unpacked Folder, Close Extension), `FOLDER`/archive metadata pill + click-to-copy SHA-256 + Worker/Fallback badge, green/amber/red token pill, smart **Copy XML** shortcut (copies 1-part directly; opens `ExportModal` for 2+ parts), and **Export Bundle** button mounting `<ExportModal />`.
- `src/components/ExportModal.jsx` — Lazy-mounted Gemini XML export modal with capture-phase keyboard isolation, token budget pills (`60K`/`120K`/`200K`/`Single File`), Gemini prompt preset selector, `stripMediaB64` & `useCanonicalContent` toggles, per-part tabs + file lists, 60K-char safe `<pre>` preview, per-part Copy, `.txt` download, and multi-part `fflate.zipSync` `.zip` download (`1500 ms` delayed Blob URL revocation).
- `src/components/PackageExplorer.jsx` — 5 priority-ordered React-state sections (`Manifest & DNR`, `Core Scripts`, `Pages & Styles`, `Vendor Libraries`, `Locales, Metadata & Assets`), Trojan Vendor alert banner (`+ Include`), collapsible **Rules** drawer + persisted ignore globs, context filter chips, `Included Only`, tri-state master checkbox, and `data-file-path` / `data-explorer-search` shortcut hooks.
- `src/components/CodeViewer.jsx` — Read-only CodeMirror 6 viewer (`oneDark`, JS/TS/JSON/HTML/CSS modes, custom dark `Ctrl+F` search panel with debounced `1000+`-capped match counter, compact **`Sinks: N ▾`** category-grouped drawer + `[` / `]` stepper, `StateField` line highlights + gutter dots, `Compartment` Wrap toggle persisted via `safeStorage`, `Copy File`, `Formatted / Raw Original` canonical toggle, `Deobf N` badge, on-demand **Deep Deobfuscate (AST)** / **Format File** / **Force AST Scan**, ultra-long-line wrap guard, `BinaryForensicCard`, 5 MB oversized text guard).
- `src/components/TriagePanel.jsx` — Manifest Surface (permissions, hosts, clickable **DNR Summary** pill, collapsible **Entrypoints** cross-check) + 4 tabs: **Flows** (risk pills + `This File` toggle), **Findings** (severity filters), **URLs** (Code + **CSS-Sourced External URLs**), and **Search** (Worker-backed global search with `Aa`/`.*`/`\b`/scope toggles and safe JSX `<mark>` highlights).

---

## 7. Data Contract (`AnalysisReport` — `schemaVersion: "0.2.0"`)
- `schemaVersion`: `"0.2.0"`
- `runtime`: `"worker" | "main-thread-fallback"`
- `metadata`: `{ fileName, format ("CRX3"|"CRX2"|"ZIP"|"FOLDER"), sha256, packageBytes, strippedWrapperDir (string|null), manifestParseStatus ("strict"|"relaxed"|"failed"|"missing"), name, rawName, description, version, manifestVersion, defaultLocale, permissions[], optionalPermissions[], hostPermissions[], optionalHostPermissions[], externallyConnectable, chromeSettingsOverrides, contentScriptMatches[], dnrRulePaths[], manifestEntrypoints[], dnrSummary }`
  - `manifestEntrypoint`: `{ path, role, manifestLine, exists, status ("INCLUDED"|"SKIPPED"|"MISSING") }`
  - `dnrSummary`: `{ totalRulesets, totalRules, securityHeaderStrips, authHeaderTampers, redirects, broadRules, regexRules, rulesets: [{ path, status, ruleCount, actionCounts, flaggedCount }] }`
- `manifest`: raw parsed `manifest.json` object (or `{}` if missing/malformed)
- `files[]`: `{ path, isBinary, isWasm, bytes, compressedBytes, magicHex, content (string|null), rawContent (string|null), skippedReason (string|null), contexts[], parseMode ("strict"|"loose"|"regex-fallback"|"skipped-size"|"skipped-vendor"|"skipped-noise"|"non-js"|"binary"), formatTier ("1A"|"1B"|"2"|"3"|"non-js"|"binary"), normalizationMode ("ast-astring"|"light-format"|"json-pretty"|"html-format"|"css-format"|"none"), deobfuscationStats (null | { foldedConcats, decodedEscapes, decodedAtob, decodedCharCode, unwrappedProps }), isMinified, forceScanned, sinks[], isVendor, isLocale, isMeta, isIgnoredByGlob, noiseReason (string|null), entropy, highEntropy, isObfuscated, obfuscationReasons[], hasTrojanApi, trojanMatches[], priorityGroup ("manifest_dnr"|"core_scripts"|"pages_styles"|"vendor"|"noise_assets") }`
  - `sink`: `{ line, column, label, category ("RHC/EVAL"|"CHROME_API"|"NETWORK"|"DOM"|"BRIDGE"), severity, snippet }`
- `endpoints[]`: `{ id, file, line, column, context, channel, role ("sender"|"receiver"), api, keys[], nearbySinks[], snippet }`
- `flows[]`: `{ id, channel, key, risk ("CRITICAL"|"HIGH"|"MEDIUM"|"INFO"), reason, sender, receiver }`
- `findings[]`: `{ id, severity ("CRITICAL"|"HIGH"|"MEDIUM"|"LOW"), ruleId, file, line, context, message }`
- `urls[]`: `{ url, file, line, context }`
- `cssUrls[]`: `{ url, file, line, context }`
- `stats`: `{ totalEntries, textFiles, binaryFiles, wasmFiles, vendorFiles, localeFiles, trojanVendorFiles, obfuscatedFiles, jsFilesParsed, looseFallbacks, skippedOversizedJs, skippedVendorJs, tier1AFiles, tier1BFiles, tier2Files, tier3Files, normalizedFiles, forceScannedFiles, cssUrlCount, dnrRulesets, dnrTotalRules, durationMs }`

### Active Edge-Case Guards
- **ZIP-bomb & folder limits:** Enforces byte ceilings on declared + actual inflated sizes and folder traversals; flags NUL bytes and WASM magic `00 61 73 6D`.
- **Wildcard flow cap:** Skips wildcard-only `storage` links and caps `*` -> `*` edges at 8 per receiver across distinct contexts.
- **`postMessage` noise filtering:** Excludes `port`/`port1`/`port2`/`worker`/`broadcastChannel.postMessage` and requires a `targetOrigin`-shaped 2nd arg for ambiguous receivers.
- **4-tier normalization & vendor skip:** Protects Chromebook RAM/CPU with Tier 1A/1B/2/3 caps while allowing 1-click **Deep Deobfuscate (AST)**, **Format File**, and **Force AST Scan** from untouched `rawContent`.
- **DNR size & finding caps:** Auto-pretty-printing capped at `<= 512 KB` & `<= 2,000` rules; per-category DNR findings capped (15 header/redirect, 6 broad) while preserving exact totals in `metadata.dnrSummary`.
- **Search safety:** Zero-length regex loop guard, priority-ordered `500` total / `40` per-file global search caps, monotonic `searchRunCounter`, and `120 ms` / `1000+` CodeMirror `Ctrl+F` counting cap.
- **Exporter safety:** Allowlist-only media Base64 stripping, CDATA `]]>` escaping, boundary-aware single-file splitting + ultra-long single-line slicing, and `fflate.zipSync` (`level: 1`) multi-part ZIP downloads.
- **Printable-text & stack-depth guards:** `atob`/`fromCharCode` decoding rejects binary/NUL payloads; `transformAst` caps recursion at depth 500; numeric-literal member accesses are never unwrapped.
- **Canonical jump & scroll guards:** `jumpToLocation()` snaps `activeViewMode` to `"canonical"` and increments `nonce`; `lastScrolledNonceRef` prevents Wrap toggles from snapping scroll position back to an old jump line.

---

## 8. Errors, Issues & All Manual Fixes Log

### Setup, Environment & CI Issues Resolved
- **PowerShell script policy:** Enabled local npm scripts via `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`.
- **`npm install` `ENOENT`:** Cleaned stray 101-byte `package-lock.json`, created `src/*` folders, saved Batch 1 files, installed packages cleanly.
- **`npm audit` 4 moderate warnings (`glob` / `minimatch`):** Build-time only inside `vite-plugin-pwa` → `workbox-build`. **Never run `npm audit fix --force`** (downgrading `vite-plugin-pwa` breaks Vite 8).
- **GitHub Pages initial 404 & Node 20 Actions warning:** Enabled **Settings → Pages → Source: GitHub Actions** and re-ran deployment; Actions v4/v5 run cleanly.

### Manual Code Fixes Applied (Do Not Revert)
1. **`src/index.css`:** Fixed malformed `- {` selector to `* {` for Tailwind CSS v4.
2. **`vite.config.js` (`modeCspPlugin`):** Changed `generateBundle` to `generateBundle: { order: "post", handler(...) }` so SHA-256 hashing runs *after* `vite-plugin-singlefile`.
3. **`vite.config.js` (`analysisWorkerVirtualPlugin`):** Switched virtual worker import to root-relative `"/src/worker/analysisWorker.js"` to avoid Windows `C:/` URL-scheme errors.
4. **`src/engine/astAnalyzer.js` (`window.postMessage` detection):** Updated `detectWrapperBody` and Section D to handle normalized `"postMessage"` (later hardened in Phase A with `isWindowPostMessageCall()`).
5. **`src/components/CodeViewer.jsx` (stale file on 2nd upload):** Changed `loadedFileRef` to compare object references (`loadedDocRef.current.file !== activeFile || loadedDocRef.current.viewMode !== effectiveViewMode`).
6. **`src/store/useWorkbenchStore.js` (stale jump highlight):** Updated `setActivePath()` to clear `jumpTarget: null` and reset `activeViewMode: "canonical"`.
7. **`src/components/TopBar.jsx` (`file://` download reliability):** Wrapped `URL.revokeObjectURL(url)` in `setTimeout(..., 1000)` (now `1500 ms` in `ExportModal.jsx`).
8. **`src/engine/vendorAndEntropy.js` & `src/engine/runPipeline.js` (entropy false alarms):** Raised `HIGH_ENTROPY_THRESHOLD` from `5.4` to `5.7` and scoped `highEntropy` and `OBFUSCATED_OR_HIGH_ENTROPY` findings strictly to JS files (`!isVendor && !isLocale && !isMeta`).
9. **`src/components/PackageExplorer.jsx` (`<details>` snap-shut bug):** Replaced controlled native `<details open={...}>` with React `useState` (`openSections` + `FolderGroup`).
10. **`src/store/useWorkbenchStore.js` (live glob re-grouping):** Imported `assignPriorityGroup` and recomputed `priorityGroup` inside `setIgnoreGlobs()`.
11. **`src/engine/runPipeline.js` (Tier 1A comment preservation):** Applied `astring` output in Tier 1A only when `file.isMinified || transformCount > 0` so clean, unminified, non-obfuscated JS files retain original developer comments.
12. **`src/engine/astNormalizer.js` (numeric literal member access guard):** Excluded numeric-literal objects (`!(node.object?.type === "Literal" && typeof node.object.value === "number")`) from bracket-property unwrapping.
13. **`src/components/CodeViewer.jsx` (wrap toggle re-scroll bug):** Added `lastScrolledNonceRef` tracking `jumpTarget.nonce` so toggling **Wrap** does not yank scroll position back to an old jump line.
14. **`src/engine/manifestAuditor.js` (giant DNR ruleset RAM guard):** Capped automatic DNR JSON pretty-printing at `<= 512 KB` and `<= 2,000` rules (`MAX_DNR_AUTO_FORMAT_BYTES`, `MAX_DNR_AUTO_FORMAT_RULES`).
15. **`src/App.jsx` (`[` / `]` sink stepping focus trap):** Split `isEditableOrEditorElement` into `isFormInputElement` and `isInsideCodeMirror` so `[`, `]`, and `/` continue working after `view.focus()` moves focus into the read-only CodeMirror editor.
16. **`src/engine/xmlExporter.js` (throwaway string allocation):** Replaced `estimateTokens("x".repeat(totalChars))` with `Math.ceil(totalChars / CHARS_PER_TOKEN)`.

---

## 9. Unified Milestone Roadmap
- **v0.1.0 (Complete, Tagged & Deployed):** Working vertical slice verified across `dev`, `build:pwa`, and `build:offline` (`file://`), live on GitHub Pages + rolling Release.
- **v0.2.0 (Complete, Tagged & Deployed):**
  - **Phase A:** Smart ingestion (folders, BOM/wrapper strip), `safeStorage.js`, `vendorAndEntropy.js` + Trojan vendor check, tolerant pre-formatted manifest auditor + entrypoint cross-check, `port.postMessage` fix + expanded sinks, stateful worker cache, Core Custom default selection, Priority-Grouped Explorer.
  - **Phase B:** `astring` + `astNormalizer.js` (Tier 1A/1B/2/3 budgets, bottom-up static deobfuscator, `lightFormatJs`, JSON/HTML/CSS formatters), `NORMALIZE_FILE` & `FORCE_SCAN_FILE` worker/fallback delta RPCs, and `CodeViewer.jsx` canonical `Formatted / Raw Original` toggle, `Deobf N` badge, ultra-long-line wrap guard, `Compartment` Wrap toggle, and `Copy File`.
  - **Phase C:** MV3 `declarativeNetRequest` static JSON ruleset auditor, Worker-backed `globalSearch.js` (`SEARCH_FILES`), custom dark CodeMirror `Ctrl+F` (`X / Y` debounced `1000+` counter), collapsible category-grouped Sinks drawer with `[` / `]` stepping, 4-tab `TriagePanel.jsx`, persisted pointer-capture splitters, and analyst shortcuts.
  - **Phase D:** Line-numbered priority-ordered chunked Gemini XML exporter (`xmlExporter.js`), `<file_inventory>`, allowlist-only media Base64 stripping, 4 Gemini prompt presets, boundary-aware single-file splitting, `fflate.zipSync` (`level: 1`) multi-part `.zip` packager, and lazy-mounted `ExportModal.jsx`.
- **v0.3 (Next Milestone — Branch `v0.3-changes`):** `eslint-scope` + `eslint-visitor-keys` (`ranges: true`, `ecmaVersion: 2024`, strict-only + fallback), `Ctrl+Click` Go-to-Definition & Find References, multi-hop flow chain stitching (`CS_MAIN → CS_ISOLATED → SW`), clickable inline CodeMirror flow jump widgets, and Vitest security fixture suite (`tests/engine.test.js`).
- **v1.0:** `@replit/codemirror-minimap` risk ticks, lazy image/SVG previews with pixel dimensions in `BinaryForensicCard`, optional Light/Dark theme switcher, and `npx vitest run` CI gate in `.github/workflows/deploy.yml`.

---

## 10. Complete Change Log
- **2026-12-05 — Architecture & Adversarial Audit:** Pivoted to Vite PWA + offline single-file dual build; resolved 7 pre-build failure points.
- **2026-12-05 — v0.1.0 (Batches 1–3, Tag & CI/CD):** Built and verified complete end-to-end vertical slice across `dev`, `build:pwa`, and `build:offline` (`file://`); applied Fixes #1–#7; updated `.gitignore`, tagged `v0.1.0`, enabled Template repository, and deployed `.github/workflows/deploy.yml` (GitHub Pages + rolling offline HTML Release).
- **2026-12-06 — Field Test & Legacy Audit:** Field-tested `v0.1.0` on Tampermonkey v5.5.1 over `file://`, audited legacy `Extension Audit Packer`, and locked the unified 4-phase `v0.2` architecture on branch `v0.2-changes`.
- **2026-12-06 — v0.2 Phase A (Batches A1–A2):** Implemented `safeStorage.js`, `vendorAndEntropy.js`, unpacked folder ingestion + BOM/wrapper stripping, pre-formatted tolerant `manifestAuditor.js`, `port.postMessage` filter + expanded sinks, stateful Worker/fallback cache, Core Custom default selection, and Priority-Grouped `PackageExplorer.jsx`; applied Fixes #8–#10.
- **2026-12-06 — v0.2 Phase B (Batches B1–B2):** Installed `astring`; implemented `astNormalizer.js`, 4-tier budgets & single-file delta rescan in `runPipeline.js` + Worker/fallback RPCs (`NORMALIZE_FILE`, `FORCE_SCAN_FILE`), and `CodeViewer.jsx` canonical `Formatted / Raw Original` toggle, `Deobf N` badge, Wrap toggle, and `Copy File`; applied Fixes #11–#13.
- **2026-12-06 — v0.2 Phase C (Batches C1–C2):** Added MV3 DNR static ruleset auditor (`auditDnrRulesets`), Worker-backed `globalSearch.js` (`SEARCH_FILES`), custom dark CodeMirror `Ctrl+F` panel, category-grouped Sinks drawer with `[` / `]` stepping, 4-tab `TriagePanel.jsx`, persisted pointer-capture splitters, and analyst shortcuts; applied Fixes #14–#15.
- **2026-12-06 — v0.2.0 Release (Phase D — Batches D1–D2):** Completed chunked Gemini XML exporter (`xmlExporter.js` with line numbers, `<file_inventory>`, media Base64 stripping, 4 prompt presets, boundary-aware splitting, and `fflate.zipSync` multi-part `.zip` packaging), persisted `exportOptions`, `ExportModal.jsx`, and `TopBar.jsx` `v0.2.0` integration; applied Fix #16; verified cleanly across `dev`, `build:pwa`, and `build:offline` (`file://`).