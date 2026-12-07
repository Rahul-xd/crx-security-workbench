# Charlotte (CRX Security Workbench) — Project State (v0.3 Phase 3B Complete)

## 1. Current Status & Verification
- **Stable Production Release:** **`v0.2.0`** tagged on `main` (`Rahul-xd/crx-security-workbench`, GitHub **Template repository** enabled; prior baseline tagged `v0.1.0`).
- **Active Branch & Milestone:** `v0.3-changes` — **v0.3 Phase 3A + 3A.5 + 3B Complete & Verified** (`schemaVersion: "0.3.0"`)
- **Completed Milestones & Phases:**
  - Architecture design & 7-point adversarial pre-build audit
  - **v0.1.0 (Batches 1–3):** Dual-mode Vite scaffold, pure JS engine, handshake-guarded Web Worker RPC, Zustand v5 store, React 19 + CodeMirror 6 3-pane UI, GitHub Actions CI/CD
  - **v0.2.0 (Phases A–D):** Priority-Grouped Explorer + Core Custom selection, `safeStorage.js`, `vendorAndEntropy.js` (Trojan vendor API check), unpacked folder ingestion, 4-tier `astNormalizer.js` (`astring` + `lightFormatJs`) + canonical/raw viewer, MV3 `declarativeNetRequest` static ruleset auditor, Worker-backed Global Search, custom dark CodeMirror `Ctrl+F`, category-grouped Sinks drawer, persisted pointer-capture splitters, analyst shortcuts, and chunked Gemini XML exporter + `ExportModal.jsx` + `fflate.zipSync` multi-part `.zip`
  - **v0.3 Phase 3A (Batches 3A1–3A2):** Rebranded to **Charlotte** (`index.html`, geometric `"C"`-shield SVG favicon/logo, PWA manifest, `charlotte-offline.html` release artifact, `TopBar.jsx` `v0.3.0`), offline reactive `urlClassifier.js` + Watchlist/Whitelist manager drawer (`charlotte-url-lists.json` import/export) + `TemplateLiteral` URL extraction + boilerplate-filtered threat-sorted XML URLs, `permissionApiMap.js` + clickable Manifest Permission audit pills with core-JS/DNR usage counts, non-starving `200+` per-file Global Search with collapsible file cards and 4-hit previews, Explorer `>= 50 KB` size badges, and Deep Deobfuscate UI polish
  - **v0.3 Phase 3A.5 (Hardening & Large-CRX Signal Cleanup):** Upgraded `fflate` to `^0.8.3` (`CVE-2026-45820`); added in-place pure-JS SHA-256 (128-byte tail buffer), selective decompression (`1 GB` declared / `300 MB` inflated / `>256 KB` binaries skipped uninflated, mitigating `CVE-2026-122146`), manifest-first DNR peek + `<= 256 KB` extensionless probing (in both `crxUnpacker.js` and `App.jsx` folders), and path-traversal/`__proto__` guards; added bundler/`webextension-polyfill` normalization (`K.default.*`, `r.Z.*`, `o.ZP.*`, `e.<ns>.*`) in `permissionApiMap.js` and `astAnalyzer.js` with `Map` lookup safety + recursion/loose-AST guards + `caseSensitive: true` audit parity; suppressed intra-context/same-file `storage` flows, deduplicated repetitive `INFO`/storage edges (`occurrences`), globally capped wildcard `INFO` edges at `60` (`stats.omittedWildcardFlows`), compacted `<flow ... />` XML with persisted `includeInfoFlows: false` toggle; routed `.svg` to `noise_assets` with `SVG_ACTIVE_CONTENT` active-markup check, added `localization/` + hashed worker vendor rules (`pdf.worker`, `lottie`, `monaco`, `tesseract`) + `xfa.org` XML schema safelisting; added 100-card pagination in `TriagePanel.jsx` and deduplicated warning banners in `CodeViewer.jsx`
  - **v0.3 Phase 3B (Vitest Suite, Context/Entrypoint Upgrades, Multi-Hop Flow Chains & UX Polish):** Added `vitest` (`v5.1.2`), `tests/engine.test.js` (20 security regression fixtures), and `npm test` CI gate in `.github/workflows/deploy.yml`; added strict primary-context precedence (`SW > OFFSCREEN > UI > CS_ISOLATED > CS_MAIN > SANDBOX > WAR > UNKNOWN`), bounded Vite/CRXJS thin-loader propagation (`<= 2 KB` / `<= 20` non-empty lines, max depth `2`), unreferenced extension HTML `UI` tagging, manifest-declared `vendor/` entrypoint promotion (`core_scripts` + Core Custom + permission counts, clearing false `hasTrojanApi`), and selective `4 MB` SW/manifest-entrypoint auto-AST ceiling; implemented pre-dedupe 2-hop `stitchMultiHopFlows()` (`CS_MAIN/WAR -> CS_ISOLATED -> SW`, `SANDBOX -> UI/CS_ISOLATED -> SW` with handler line containment, top `25`), `<multi_hop_chains>` XML export, Worker/Store `flowChains` delta parity, and 3-step `ORIGIN` / `RELAY (-> L...)` / `TARGET` chain cards in `TriagePanel.jsx`; shipped `src/utils/contextMeta.js` badge tooltips across all 3 panes, color-coded Lucide file-type icons in `PackageExplorer.jsx`, strict `http(s)://` **Open** links (including Threats) in `TriagePanel.jsx`, filter-synced `Sinks: X/Y` counter + `Wrapped` flash in `CodeViewer.jsx`, and adjacent `TemplateLiteral` URL splitting in `astAnalyzer.js`
- **Verified Working In All Modes:**
  - `npm test` (**20 / 20** Vitest security fixtures passing)
  - `npm run dev` (local Vite dev server)
  - `npm run build:pwa` + `npm run preview` (primary HTTPS Static PWA in `dist/`)
  - `npm run build:offline` (air-gapped single-file HTML in `dist-offline/index.html` opened directly via `file://` with 0 CSP errors, green `Worker` badge, working `.txt`/`.zip`/`charlotte-url-lists.json` downloads, Watchlist/Whitelist persistence, working external `Open` links, and verified against large 250 MB+ official `.crx` packages, Adblock Plus v4.51.0, Sidebar v5.0.43, React DevTools v5.8.0, Tampermonkey v5.5.1, Video Download Helper v18.7.9.2, and 1VPN v4.2.4)
- **Next Up:**
  - **Phase 3C (Final `v0.3` Phase):** Install `eslint-scope` + `eslint-visitor-keys` and build lazy on-demand `INDEX_SYMBOLS` worker RPC (`<= 1.2 MB`, strict-only AST, 3-file LRU, clone-safe flat `{ defs, refs }` table) powering unified **token-first `Ctrl+Click` / `Cmd+Click`** (local Go-to-Definition / Find References + cross-context bridge jump + 2-section wrapper popover), a `Compartment`-mounted clickable **`⇄` Flow Gutter**, **`← / →` (`Alt+Left` / `Alt+Right`) Back/Forward jump history**, and a clean **2-row 1366px `CodeViewer` header**.

---

## 2. How the Source Code Works (Plain-English Reading Guide)

Think of **Charlotte** as **four clean, isolated layers**—you never have to hold all files in your head at once:

1. **Utilities (`src/utils/`):** Browser-safe helpers (`safeStorage.js` wraps `localStorage` under the `crx_wb_` prefix so locked-down `file://` profiles never throw `SecurityError`; `contextMeta.js` is the shared source of truth for execution-context short labels and hover tooltips across all 3 panes).
2. **The Brain (`src/engine/`):** 100% pure JavaScript with zero React and zero DOM/HTML APIs. Give it an archive (`ArrayBuffer`) or unpacked folder entries, and it returns a plain JSON object called `AnalysisReport` (`schemaVersion: "0.3.0"`).
3. **The Bridge (`src/worker/` + `src/store/`):**
   - `src/worker/` runs the Brain in a background browser thread (**Web Worker**) so Chrome never freezes, keeps a stateful cache (`packageCache`) of the open package in RAM for instant single-file re-scans (`NORMALIZE_FILE`, `FORCE_SCAN_FILE`) and non-starving cross-file search (`SEARCH_FILES`), and mirrors the exact same cache in chunked main-thread fallback mode if `file://` blocks Blob workers.
   - `src/store/useWorkbenchStore.js` is the app's single **shared memory board** (Zustand v5). Every UI panel reads from and writes to this store.
4. **The Screen (`src/components/` + `src/App.jsx`):** Thin React 19 UI panels that display whatever sits in `useWorkbenchStore`, linked by resizable splitters and global analyst shortcuts.

### What Happens When You Drop a `.crx`, `.zip`, or Unpacked Folder (Step-by-Step Trace)
1. **`App.jsx`** catches the drop or file/folder picker selection.
   - For `.crx`/`.zip`: calls `analyzeFile(file)` in **`useWorkbenchStore.js`**.
   - For unpacked folders: walks directories with a full `readEntries()` loop (bypassing Chromium's 100-entry cap), skips `.git/` and `node_modules/`, peeks `manifest.json` via `extractDnrPathsFromManifestText()` so extensionless DNR rulesets read as text up to `5 MB`, probes other extensionless files `<= 256 KB` provisionally as text, slices only the first 16 bytes of binary/WASM files, and calls `analyzeFolderFiles(descriptors, folderName)`.
2. **`useWorkbenchStore.js`** forwards the bytes/descriptors + persisted `ignoreGlobs` to **`workerClient.js`**.
3. **`workerClient.js`** runs a 1.5s `PING`/`PONG` handshake with **`analysisWorker.js`**, then transfers `ArrayBuffer`s zero-copy via `ANALYZE` or `ANALYZE_FOLDER`. (If `file://` blocks workers, it runs `runPipeline()` on the main thread with `yieldToMain: true`.)
4. **`runPipeline.js`** executes the engine stages in order:
   - **`crxUnpacker.js`**: Unpacks CRX3/CRX2/ZIP (or normalizes folder descriptors) via `fflate ^0.8.3`, computes SHA-256 (Web Crypto with zero-copy in-place pure-JS fallback using a 128-byte tail buffer), runs a `<1 ms` manifest-first DNR peek so extensionless UUID rulesets inflate cleanly up to `5 MB`, selectively skips inflating `> 256 KB` binaries and `> 5 MB` text files inside `fflate`'s `filter()` callback (`1 GB` declared / `300 MB` inflated / `200x` ratio cap above `512 KB`), blocks `..`/`\0`/`__proto__` paths, strips UTF-8 BOMs and single wrapper folders, and records binary/WASM magic hex bytes.
   - **`manifestAuditor.js`**: Parses `manifest.json` (tolerating JSONC comments/trailing commas or degrading gracefully to `{}`), pretty-prints it so manifest findings point to exact line numbers, resolves `_locales` `__MSG_*__` names, tags file execution contexts (`SW`, `OFFSCREEN`, `UI`, `CS_ISOLATED`, `CS_MAIN`, `SANDBOX`, `WAR`) ordered by `sortContextsByPrecedence()`, follows HTML `<script src>` (including unreferenced non-vendor/non-meta extension HTML pages tagged `UI`), traces bounded Vite/CRXJS thin loaders (`<= 2 KB` / `<= 20` non-empty lines, max depth `2`), tracks `manifestDeclaredPaths` for entrypoint promotion, flags risky permissions/CSPs/overrides, and runs `auditDnrRulesets()` to pre-format (up to `512 KB` / `2,000` rules) and audit MV3 `declarativeNetRequest` static JSON rulesets.
   - **`vendorAndEntropy.js`**: Classifies every file for vendor libraries (including Vite/Rollup-hashed `pdf.worker`, `vue`/`react`-`lottie`, `monaco`, `tesseract`), locales (`_locales/`, `localization/`, `locales/`, `i18n/`, `translations/`), metadata, lockfiles, repeated generated chunks, custom ignore globs, Shannon entropy (JS > `5.7`), obfuscation patterns (`_0x...`, hex/unicode runs, `fromCharCode`, `eval+atob`), active-capability **Trojan vendor APIs** (suppressed when promoted as a manifest entrypoint), and assigns one of the 5 priority groups (`manifest_dnr`, `core_scripts` [incl. manifest-declared `vendor/` entrypoints], `pages_styles`, `vendor`, `noise_assets` [incl. `.svg`, scanned for `SVG_ACTIVE_CONTENT`]).
   - **`astNormalizer.js`**: Normalizes custom JS under 4 tiered budgets before AST scanning—Tier 1A (`<= 350 KB`, `1.5 MB` cumulative cap) runs strict `acorn` + bottom-up static deobfuscation + `astring` (applied only when minified or transforms fired, preserving comments on clean files); Tier 1B (`350 KB–1.2 MB`) runs O(N) `lightFormatJs` on minified files; Tier 2 (`1.2–2.5 MB`, or selectively **`4 MB`** for `SW` / manifest entrypoints) scans raw with an on-demand **Format File** button; Tier 3 (`> 2.5 MB` / `> 4 MB` SW or non-entrypoint vendor/locale/meta) skips auto-AST with an on-demand **Force AST Scan** button. Original untouched source stays in `file.rawContent` while canonical text lives in `file.content`.
   - **`astAnalyzer.js`**: Extracts external URLs from CSS files into `cssUrls`, and runs Acorn (+ `acorn-loose` + regex fallback) on canonical `file.content` so all line numbers align 1:1 with the formatted viewer. Normalizes bundler/`webextension-polyfill` wrappers (`K.default.*`, `r.Z.*`, `o.ZP.*`, `e.<ns>.*`) across Pass 1 aliases/wrappers, `inspectHandlerBody()`, and Pass 2 using `Map`-backed namespace allowlists (`js-cookie` string-arg guard, recursion depth cap `64`, sparse `acorn-loose` arg guards), extracts sinks, bridges (filtering `port.postMessage`/`worker.postMessage` noise and recording receiver `handlerStartLine`/`handlerEndLine`), string + `TemplateLiteral` URLs (splitting adjacent protocol boundaries cleanly), and dynamic `executeScript`/`offscreen` contexts (re-sorted via `sortContextsByPrecedence()` after propagation).
   - **`permissionApiMap.js` + `flowLinker.js`**: Computes core-JS (including promoted manifest entrypoints) + static-DNR usage counts per declared permission (`metadata.permissionUsage`) using two-tier polyfill-aware regexes, finalizes manifest entrypoint cross-check statuses (`INCLUDED`/`SKIPPED`/`MISSING`), stitches escalating 2-hop trust-boundary chains (`stitchMultiHopFlows()`) on pre-dedupe raw edges before suppressing intra-context/same-file `storage`, deduplicating multi-site `storage`/`INFO` with `occurrences`, and globally capping wildcard `INFO` edges at `60` (`stats.omittedWildcardFlows`), and sorts findings.
5. **`analysisWorker.js`** builds `packageCache` via `createPackageCacheFromReport()` and returns `AnalysisReport` to **`useWorkbenchStore.js`**, which applies **Core Custom** selection (including manifest-declared `vendor/` entrypoints), estimates Gemini tokens via **`xmlExporter.js`**, and opens `manifest.json`.
6. **Live Worker Operations, Reactive URL Triage & Lazy Export (Zero Re-Unpack):**
   - Clicking **Deep Deobfuscate (AST)**, **Format File**, or **Force AST Scan** sends `NORMALIZE_FILE` or `FORCE_SCAN_FILE`, mutating only that file inside `packageCache` and returning a compact `FILE_UPDATED` delta (including refreshed `flowChains`, `permissionUsage`, and `omittedWildcardFlows`).
   - Running a **Global Search** (`Ctrl+Shift+F`) or clicking any **Manifest Permission Pill** (case-sensitive 1:1 parity) sends `SEARCH_FILES` to **`globalSearch.js`** inside the worker, scanning **every** file in scope (per-file count capped at `200+`, `18` previews/file, `1,000` stored previews total).
   - **`urlClassifier.js`** runs reactively via `useMemo` inside `TriagePanel.jsx` (and inside `xmlExporter.js`) with strict precedence: **User Watchlist (`threat`) > User Whitelist (`safe`) > Built-in generic rules**.
   - Opening **Export Bundle** lazily runs `exportChunkedGeminiXml()` inside **`ExportModal.jsx`**, building priority-ordered, line-numbered, media-Base64-stripped, boilerplate-URL-filtered XML chunks with compact `<multi_hop_chains>` and 1-line `<flow ... />` tags (`includeInfoFlows: false` default, capped at `40` when enabled), optional Gemini review prompt prependers, and `fflate.zipSync` multi-part `.zip` packaging.
7. **The 3 Resizable UI Panes Render:**
   - **`TopBar.jsx`**: **Charlotte** geometric `"C"`-shield brand + `v0.3.0`, **Open ▾** menu (`.CRX/.ZIP`, Unpacked Folder, Close Extension), metadata/format/`sha256`/Worker pills, green/amber/red token budget pill, smart **Copy XML** shortcut, and **Export Bundle** modal trigger.
   - **`PackageExplorer.jsx`**: 5 priority-ordered sections (`Manifest & DNR` → `Core Scripts` → `Pages & Styles` → `Vendor` [collapsed] → `Locales, Metadata & Assets` [collapsed]), color-coded file-type icons, inline file size badges (`>= 50 KB`, amber `>= 250 KB`), context badge hover tooltips, Trojan Vendor alert with `+ Include`, context filter chips, tri-state master checkbox, and collapsible **Rules** drawer.
   - **`CodeViewer.jsx`**: Read-only CodeMirror 6 viewer with custom dark `Ctrl+F` (`X / Y` counter), context tooltips, filter-synced **`Sinks: X/Y ▾`** category-grouped drawer + active row highlight + `[` / `]` stepper + `1.2s` `Wrapped` flash, **Formatted vs. Raw Original** toggle, `Deobf N` breakdown badge, scoped on-demand action controls, non-stacking state-aware ultra-long-line banner with `×` dismiss, `Compartment` Wrap toggle, `Copy File`, and `BinaryForensicCard` (with large-binary uninflated notice).
   - **`TriagePanel.jsx`**: Manifest Surface (clickable Permission audit pills with usage counts/`implicit` tags, clickable **DNR** pill, collapsible **Entrypoints** cross-check) and 4 tabs with 100-card pagination (`Show 100 more`) + context tooltips: **Flows** (3-step **Multi-Hop Chains** cards above 1-hop flows, `This File`, `×N` dedupe badges, `omittedWildcardFlows` footnote), **Findings** (severity filters), **URLs** (reactive Threat-first classifier, `Hide Safe`, bold hostnames, explicit `http(s)://` **Open** button incl. Threats, click-to-copy, inline **Watchlist / Whitelist** JSON manager), and **Search** (Permission Audit banner, `Collapse All / Expand All`, collapsible file cards with `200+` badges & 4-hit preview toggle).

### Recommended Order to Read the Codebase (Easiest → Deepest)
1. **`index.html` → `src/main.jsx` → `src/utils/safeStorage.js` → `src/utils/contextMeta.js` → `src/App.jsx`** (boot, tooltips, splitters, shortcuts, drag-and-drop & folder traversal with manifest-first DNR peek).
2. **`src/store/useWorkbenchStore.js`** (all app state, Core Custom selection logic, delta merges, Watchlist/Whitelist state, permission audit bridge, global search state, persisted pane widths & export options).
3. **`src/engine/runPipeline.js`** (the master step-by-step checklist, selective 4 MB SW cap, SVG active-content scan, and single-file rescan/cache rebuilders).
4. **`src/engine/crxUnpacker.js` → `vendorAndEntropy.js` → `manifestAuditor.js` → `urlClassifier.js` → `permissionApiMap.js` → `globalSearch.js` → `flowLinker.js` → `xmlExporter.js`** (clean, self-contained engine modules).
5. **`src/engine/astNormalizer.js` → `src/engine/astAnalyzer.js`** (deepest engine logic: AST deobfuscation, `lightFormatJs`, polyfill normalization, `postMessage` disambiguation, sinks, and bridge extraction).
6. **`tests/engine.test.js`** (20 deterministic Vitest security regression fixtures locking down every engine invariant).
7. **`src/worker/analysisWorker.js` → `src/worker/workerClient.js` → `vite.config.js`** (background threading, stateful delta/search cache, and dual PWA/offline builds).
8. **`src/components/TopBar.jsx` → `ExportModal.jsx` → `PackageExplorer.jsx` → `TriagePanel.jsx` → `CodeViewer.jsx`** (`CodeViewer.jsx` and `TriagePanel.jsx` are the richest UI files).

---

## 3. Project Origin, Field Tests & Architectural Decisions

### Original Prototype & Pre-Build Audit
- **Discarded Prototype (`crx-reviewer.html`):** Early single-file HTML using CDN UMD scripts over `file://`. Replaced with a single modular Vite + React codebase compiling into two isolated outputs:
  1. **Primary (`npm run build:pwa`):** HTTPS Static PWA hosted on GitHub Pages with Workbox offline caching.
  2. **Air-Gapped Backup (`npm run build:offline`):** Single-file `dist-offline/index.html` (`charlotte-offline.html` on rolling Release) via `vite-plugin-singlefile` for direct `file://` double-click on locked-down Chromebooks.
- **Pre-Build Audit Fixes (Baked In):** Native Promise RPC (`workerClient.js`, no Comlink), mode-specific post-bundle CSP (`connect-src 'self'` for PWA; `connect-src 'none'` + auto-hashed `script-src 'sha256-...'` for offline HTML), pure-JS SHA-256 fallback on opaque `file://` origins, and strict-only AST transforms (never pass `acorn-loose` ASTs into `astring` or `eslint-scope`).

### Field Tests & Locked `v0.3` Decisions
- **v0.1.0 Field Test (Tampermonkey v5.5.1 over `file://`) + Legacy Tool Audit:** Drove all four `v0.2.0` phases.
- **v0.2.0 Field Test (Video Download Helper, Volume Master, Gemini cloud chat) + URL Bookmarklet Audit:** Drove Phase 3A (Charlotte rebrand, offline reactive `urlClassifier.js` + local Watchlist/Whitelist JSON manager, clickable Manifest Permission audit pills, non-starving `200+` Global Search, Explorer size badges, Deep Deobfuscate polish).
- **Phase 3A.5 Field Tests (Video Download Helper v18.7.9.2, 1VPN v4.2.4, Adblock Plus v4.51.0, Sidebar v5.0.43, and 250 MB+ official `.crx` packages):** Drove `fflate ^0.8.3` CVE fix, selective decompression + manifest-first DNR peek, in-place pure-JS SHA-256, `Map`-backed polyfill normalization, flow deduplication/wildcard capping, compact XML (`includeInfoFlows: false`), `.svg` -> `noise_assets` + `SVG_ACTIVE_CONTENT`, hashed worker vendor matchers, `xfa.org` safelisting, and 100-card pagination.
- **Phase 3B Field Tests (Adblock Plus v4.51.0, Sidebar v5.0.43, React DevTools v5.8.0, Tampermonkey v5.5.1) & Locked Phase 3C Architecture:**
  - **Context & Entrypoint Precision:** Bounded Vite/CRXJS thin-loader propagation (`<= 2 KB` / `<= 20` non-empty lines, max depth `2`), strict primary-context precedence (`SW > OFFSCREEN > UI > CS_ISOLATED > CS_MAIN > SANDBOX > WAR`), unreferenced HTML `UI` tagging, manifest-declared `vendor/` entrypoint promotion, and selective `4 MB` SW/manifest-entrypoint auto-AST ceiling.
  - **Multi-Hop Flow Stitching:** Runs on pre-dedupe `rawEdges` *before* the 60-edge wildcard cap with strict relay handler line containment (`handlerStartLine`/`handlerEndLine`) so benign-looking relay hops still escalate cleanly without false positives.
  - **Analyst Ergonomics:** Shared `contextMeta.js` tooltips clarifying `WAR` and all execution contexts, color-coded Lucide icons replacing Explorer's single icon slot, strict `http(s)://` `<a target="_blank" rel="noopener noreferrer">` **Open** links (including Threats, CSP-safe over `file://`), filter-synced `Sinks: X/Y` counter + `Wrapped` flash, and adjacent `TemplateLiteral` URL splitting.
  - **Locked Phase 3C Design:** Rather than inline CodeMirror `Decoration.widget` badges (line-height jitter risk), build a `Compartment`-mounted clickable **`⇄` Flow Gutter** + unified **token-first `Ctrl+Click` / `Cmd+Click`** (1. local bound identifier -> `eslint-scope` Go-to-Def / References; 2. bridge API callee / message key -> flow counterpart jump; 3. custom wrapper -> 2-section popover) backed by lazy `INDEX_SYMBOLS` worker RPC (`<= 1.2 MB`, strict AST, 3-file LRU, flat serializable `{ defs, refs }` table, canonical-only), paired with **`← / →` (`Alt+Left` / `Alt+Right` with `preventDefault()`) jump history** and a **2-row 1366px `CodeViewer` header**.

---

## 4. Environment, Git/CI & Locked Stack
- **Dev Machine:** Windows PowerShell — `C:\Users\potta.rahul\Desktop\crx-security-workbench`
- **Runtime:** Node `v26.14.0`, npm `11.21.3` (requires Node >= 20.19.0 for Vite 8)
- **GitHub Repo:** `https://github.com/Rahul-xd/crx-security-workbench` (Public, **Template repository** enabled)
  - **Live PWA:** `https://rahul-xd.github.io/crx-security-workbench/`
  - **Rolling Offline HTML:** `offline-latest` release (`charlotte-offline.html` once `v0.3` merges to `main`; currently `crx-workbench-offline.html` on `v0.2.0`)
  - **Branches / Tags:** `main` (`v0.2.0`), tags `v0.1.0` & `v0.2.0`, `v0.3-changes` (active dev — Phase 3B complete)
- **Production Dependencies (`package.json`):**
  - UI & State: `react` ^19.3.1, `react-dom` ^19.3.1, `zustand` ^5.1.0, `lucide-react` ^1.88.0
  - Editor: `codemirror` ^6.0.2, `@codemirror/view` ^6.44.0, `@codemirror/state` ^6.7.6, `@codemirror/commands` ^6.11.2, `@codemirror/language` ^6.13.1, `@codemirror/search` ^6.7.3, `@codemirror/theme-one-dark` ^6.1.3, `@codemirror/lang-javascript` ^6.2.5, `@codemirror/lang-json` ^6.0.2, `@codemirror/lang-html` ^6.4.12, `@codemirror/lang-css` ^6.3.1
  - Engine: `fflate` ^0.8.3, `acorn` ^8.15.0, `acorn-walk` ^8.3.4, `acorn-loose` ^8.4.0, `astring` *(Phase 3C adds `eslint-scope` + `eslint-visitor-keys`)*
- **Dev Dependencies:**
  - `vite` ^8.4.0, `@vitejs/plugin-react` ^6.3.0, `tailwindcss` ^4.3.5, `@tailwindcss/vite` ^4.3.5, `vite-plugin-pwa` ^2.0.0, `vite-plugin-singlefile` ^2.3.4, `vitest` ^5.1.2
- **npm Scripts:** `dev` (`vite`), `build:pwa` (`vite build --mode pwa`), `build:offline` (`vite build --mode offline`), `preview` (`vite preview --outDir dist`), `test` (`vitest run`), `test:watch` (`vitest`)

---

## 5. Locked Architecture Rules & Guardrails
1. **Zero Exfiltration & Anti-XSS:** 100% client-side execution in browser RAM. Never use `dangerouslySetInnerHTML` or `innerHTML`. Never make live network/DoH calls (`connect-src 'none'` in offline mode). External URL `Open` links must pass `new URL()` validation strictly requiring `http:` or `https:` and include `target="_blank" rel="noopener noreferrer"`.
2. **Mode-Isolated Dual Builds (`vite.config.js`):**
   - `pwa` mode: `VitePWA` (`injectRegister: "script"`), `worker.format: "es"`, `dist/`, CSP `script-src 'self'`, `connect-src 'self'`, `worker-src 'self' blob:`, `manifest-src 'self'`.
   - `offline` mode: `viteSingleFile`, `worker.format: "iife"`, `dist-offline/`, strips `<link rel="manifest">`, CSP `script-src 'sha256-...'`, `connect-src 'none'`, `worker-src blob:`.
3. **Worker Virtual Module & Stateful Cache Parity:** `virtual:analysis-worker` resolves to `/src/worker/analysisWorker.js?worker` (dev/pwa) and `?worker&inline` (offline). `workerClient.js` enforces a 1.5s `PING`/`PONG` handshake before zero-copy transfer, falls back cleanly on blocked `file://` environments, and mirrors `packageCache`, `FILE_UPDATED` (including `flowChains`, `permissionUsage`, and `stats`), `SEARCH_FILES`, and `CLOSE_PACKAGE` identically in both modes.
4. **Offline CSP Script-Tag Safety:** Never put a raw literal closing script tag inside any JS string, regex, or comment (use `"scr" + "ipt"`) so `modeCspPlugin`'s regex never terminates early during `build:offline`.
5. **Strict-Only AST Transforms & Prototype Safety:** Never pass `acorn-loose` ASTs into `astring` or `eslint-scope`; guard recursive AST walks (`MAX_TRANSFORM_DEPTH = 500`, `MAX_MEMBER_RESOLVE_DEPTH = 64`), reject NUL/non-printable `atob`/`fromCharCode` payloads, guard numeric-literal member expressions (`123["toString"]`), use `Map`/`Set` or `Object.hasOwn()` for all untrusted AST/ZIP key lookups, and guard sparse `acorn-loose` `arguments`.
6. **Large-CRX & Unpacker Safety (`fflate ^0.8.3`):** Enforce selective decompression in `filter()` (`<= 5 MB` text, `<= 256 KB` binary/extensionless probe, manifest-peeked DNR rulesets up to `5 MB`, `<= 300 MB` inflated RAM cap, `<= 1 GB` declared archive ceiling, `>200x` ratio cap above `512 KB`), reject `..`/`\0`/`__proto__`/`prototype`/`constructor` path segments, and hash SHA-256 in place when `crypto.subtle` is absent.
7. **URL Forensics & Public Repo Hygiene:** Never commit internal/campaign watchlists to Git. Keep `urlClassifier.js` reactive with strict precedence (`Watchlist > Whitelist > Built-in generic rules`) and dotless substring support (`!rule.includes(".")`).
8. **Allowlist-Only Media Base64 Stripping:** `stripMediaBase64` strips only `image/*`, `font/*`, `audio/*`, `video/*`, and `application/font-*` data URIs (`>= 200` chars); never strips JS, HTML, or `octet-stream`.
9. **Safe Persistence (`safeStorage.js`):** All `localStorage` reads/writes use `crx_wb_` prefix with `try/catch` and an in-memory fallback for restricted `file://` profiles.
10. **UI-Free Engine Layer & Automated CI Gate:** `src/engine/` must stay 100% free of React and DOM imports, and `npm test` (`tests/engine.test.js`) runs as a mandatory CI gate in `.github/workflows/deploy.yml` before production builds.
11. **Zustand v5 + React 19 Selector Stability:** Subscribe with atomic selectors (`useWorkbenchStore((s) => s.field)`) or `useShallow`; precompute derived objects (`tokenStats`) inside store mutations.
12. **CodeMirror 6, Modal & Explorer State Safety:** Clamp AST lines to `[1, doc.lines]`, deduplicate/sort ascending before `RangeSetBuilder`, destroy `EditorView` cleanly on unmount/mode swap, track `{ file, viewMode }` in `loadedDocRef` and last scrolled nonce in `lastScrolledNonceRef`, debounce `Ctrl+F` counting `120 ms` on docs `> 100 KB` (cap `1000+`), sync sink traversal cursor + `[` / `]` listener with active severity filter (`activeStepList`), pause wrap on lines > 4,000 chars, isolate modal keyboard events in capture phase (`ExportModal`), manage collapsible Explorer sections via React state, and paginate `TriagePanel` lists at `100` cards.
13. **CodeMirror CSS Contract (`src/index.css`):** `.cm-sink-line`, `.cm-critical-line`, `.cm-jump-line`, `.cm-sink-gutter`, `.cm-sink-dot`, `.cm-sink-dot-critical`.

---

## 6. Complete File Tree & Module Exports

### Root, CI, Tests & Styles
- `.gitignore` — Excludes `node_modules/`, `dist/`, `dist-offline/`, `.vite/`, `*.log`, `crx-workbench-offline.html`, `charlotte-offline.html`, `*.crx`, `*.zip`, `*_gemini_bundle.txt`, `.env*`, OS clutter.
- `.github/workflows/deploy.yml` — Runs `npm ci`, `npm test` CI security gate, builds & deploys GitHub Pages PWA + uploads `charlotte-offline.html` to rolling `offline-latest` GitHub Release on pushes to `main`.
- `tests/engine.test.js` — 20 pure-Node Vitest security regression fixtures covering unpacker/CVE-2026-45820/DNR peek/`__proto__`, manifest/DNR/SVG active content, vendor/Trojan, AST normalizer, polyfill/`Object.prototype`/adjacent template URLs, flow dedupe/wildcard cap/multi-hop stitching (positive + negative containment), context precedence + thin-loader propagation + unreferenced HTML `UI` + vendor entrypoint override, permissions, URL classifier, non-starving search, and XML/ZIP export.
- `PROJECT_STATE.md`, `package.json`, `vite.config.js` (Charlotte PWA manifest + post-order CSP), `index.html` (Charlotte title + geometric `"C"`-shield SVG favicon), `src/index.css`.

### Browser Utilities
- `src/utils/safeStorage.js`
  - `isLocalStorageAvailable()`, `storageGet(key, fallback?)`, `storageSet(key, value)`, `storageRemove(key)`, `storageGetJson(key, fallback?)`, `storageSetJson(key, value)`
- `src/utils/contextMeta.js`
  - `CONTEXT_META`, `getContextTooltip(ctx)`

### Pure Analysis Engine & Worker RPC
- `src/engine/crxUnpacker.js`
  - `UNPACK_LIMITS` (`10 MB` header, `1 GB` declared archive, `300 MB` inflated RAM, `5 MB` single text, `256 KB` binary magic, `15,000` entries, `200x` ratio cap above `512 KB`)
  - `sha256Hex` (Web Crypto + in-place 128-byte-tail pure-JS fallback), `stripBom`, `isTextExtension`, `extractDnrPathsFromManifestText`, `stripCommonWrapperDir`, `unpackCrx`, `prepareFolderEntries`
- `src/engine/vendorAndEntropy.js`
  - `DEFAULT_IGNORE_GLOBS`, `isMetaPath`, `isLocalePath` (`_locales/`, `localization/`, `locales/`, `i18n/`, `translations/`), `isVendorDirPath`, `isVendorFilePath` (incl. hashed `pdf.worker`, `lottie`, `monaco`, `tesseract`), `detectRepeatedChunkPaths`, `computeShannonEntropy`, `detectObfuscation`, `detectTrojanApis`, `parseIgnoreGlobs`, `matchesIgnoreGlobs`, `classifyFile`, `assignPriorityGroup` (promotes `isManifestEntrypoint` JS to `core_scripts`; routes `.svg` to `noise_assets`)
- `src/engine/manifestAuditor.js`
  - `sortContextsByPrecedence` (`SW > OFFSCREEN > UI > CS_ISOLATED > CS_MAIN > SANDBOX > WAR > UNKNOWN`), `normalizePath`, `resolveRelativePath`, `parseAndFormatManifest`, `findManifestKeyLine`, `auditDnrRulesets` (`512 KB` / `2,000`-rule auto-pretty cap), `resolveLocaleMessage`, `propagateHtmlScriptContexts`, `auditManifest` (bounded thin-loader propagation, unreferenced HTML `UI` tagging, `manifestDeclaredPaths`)
- `src/engine/urlClassifier.js`
  - `URL_CATEGORY_PRIORITY`, `parseUrlParts`, `splitUrlForDisplay`, `normalizeDomainRule`, `parseDomainListInput`, `classifyUrl` (incl. `xfa.org` XML namespace safelist & dotless Watchlist substring matching), `isXmlNamespaceBoilerplate`, `classifyUrls`
- `src/engine/permissionApiMap.js`
  - `getPermissionRule(permission)` (two-tier polyfill/bundler regexes incl. `downloads.open`/`shelf`/`ui`, `idle`, `search`), `computePermissionUsageCounts(permissions, files, dnrSummary)` (includes `forceScanned || isManifestEntrypoint`)
- `src/engine/astNormalizer.js`
  - `isMinifiedJs`, `hasUltraLongLine`, `normalizeJavaScriptTier1A`, `lightFormatJs`, `formatJson`, `formatHtmlOrCss`
- `src/engine/astAnalyzer.js`
  - `analyzeJavaScriptFile` (`Map`-backed polyfill normalization across Pass 1/`inspectHandlerBody`/Pass 2, `js-cookie` guard, depth-64 member resolution cap, sparse `acorn-loose` arg guards, `TemplateLiteral` URLs with adjacent-protocol splitting, `handlerStartLine`/`handlerEndLine` on receiver endpoints), `extractUrlsFromCss`
- `src/engine/globalSearch.js`
  - `SEARCH_LIMITS` (`MAX_COUNT_PER_FILE: 200`, `MAX_HITS_PER_FILE: 18`, `MAX_STORED_PREVIEWS: 1000`, `MAX_PREVIEW_CHARS: 180`)
  - `searchCachedFiles(files, options)`
- `src/engine/flowLinker.js`
  - `stitchMultiHopFlows(rawEdges, endpoints)` (escalating 2-hop chains with handler containment, capped at `25`)
  - `linkCrossContextFlowsWithStats(endpoints)` -> `{ flows, flowChains, omittedWildcardFlows }` (stitches chains before dedupe/wildcard cap, suppresses same-context/same-file `storage`, deduplicates repetitive `INFO`/storage edges with `occurrences`, caps wildcard `INFO` edges globally at `60`)
  - `linkCrossContextFlows(endpoints)`
- `src/engine/xmlExporter.js`
  - `GEMINI_PROMPT_PRESETS`, `GEMINI_PROMPT_PRESET_LIST`, `stripMediaBase64`, `estimateTokens`, `estimateSelectedTokens`, `exportChunkedGeminiXml` (`<multi_hop_chains>` + compact 1-line `<flow ... />`, `includeInfoFlows: false` default / cap `40`, `omitted_info`, classified boilerplate-omitted URLs), `exportGeminiXml`, `buildExportZipBytes`
- `src/engine/runPipeline.js`
  - `FORMAT_TIER_LIMITS` (incl. `TIER_2_SW_MAX_BYTES: 4 MB`), `runPipeline` (manifest-entrypoint promotion + `hasTrojanApi` suppression, post-dynamic context precedence, `SVG_ACTIVE_CONTENT`, `flowChains`, `stats.omittedWildcardFlows`), `createPackageCacheFromReport`, `normalizeAndRescanFile`, `forceScanFile`, `rebuildDerivedPackageData`
- `src/worker/analysisWorker.js` — `PING`, `CLOSE_PACKAGE`, `ANALYZE`, `ANALYZE_FOLDER`, `NORMALIZE_FILE`, `FORCE_SCAN_FILE`, `SEARCH_FILES` (`FILE_UPDATED` includes `flowChains`).
- `src/worker/workerClient.js` — `analyzePackage`, `analyzeFolder`, `normalizeFileInPackage`, `forceScanFileInPackage`, `searchFilesInPackage`, `closePackage`, `getFallbackCachedPackage`, `terminateAnalysisWorker`.

### Store & 3-Pane Workbench UI
- `src/store/useWorkbenchStore.js`
  - Exports: `useWorkbenchStore`, `DEFAULT_SELECTION_RULES`, `DEFAULT_EXPORT_OPTIONS` (`includeInfoFlows: false`), `PANE_WIDTH_LIMITS`, `DEFAULT_GLOBAL_SEARCH_OPTIONS`
  - Includes `flowChains` delta merging, manifest-entrypoint exemption in `computeSelectionForRules()`, `flowChains` file coverage in `buildRiskyPathSet()` / `selectFlowsAndFindings()`, URL Watchlist/Whitelist persistence, `hideSafeUrls`, case-sensitive `auditPermission`, `activePermissionAudit`, and `includeInfoFlows` export persistence.
- `src/main.jsx` — React 19 `StrictMode` root mount.
- `src/App.jsx` — Resizable 3-pane workbench shell (`pointerCapture` splitters, drag-and-drop archives + unpacked folders with manifest-first DNR peek & extensionless probing, analyst keyboard shortcuts).
- `src/components/TopBar.jsx` — **Charlotte** geometric `"C"`-shield SVG + `v0.3.0` badge, Open menu, metadata/Worker pills, token pill, smart Copy XML, Export Bundle (`<ExportModal />`).
- `src/components/ExportModal.jsx` — Lazy-mounted chunked XML export modal with capture-phase keyboard isolation, `includeInfoFlows` toggle, prompt presets, 60K-char preview, per-part Copy, `.txt`/`.zip` download.
- `src/components/PackageExplorer.jsx` — 5 priority-ordered React-state sections, color-coded Lucide file-type icons, inline file size badges (`>= 50 KB`, amber `>= 250 KB`), context badge hover tooltips, Trojan Vendor banner, Rules drawer, context chips, tri-state master checkbox.
- `src/components/CodeViewer.jsx` — Read-only CodeMirror 6 viewer with custom dark `Ctrl+F`, context badge tooltips, filter-synced `Sinks: X/Y` category-grouped drawer + active row highlight + `[`/`]` stepper + `Wrapped` flash, Formatted/Raw toggle, enriched `Deobf N` badge, scoped Deep Deobfuscate button, non-stacking state-aware ultra-long-line banner with `×` dismiss, `Compartment` Wrap toggle, Copy File, `BinaryForensicCard` (with uninflated >256 KB notice).
- `src/components/TriagePanel.jsx` — Manifest Surface (clickable Permission audit pills with counts/`implicit` markers, DNR pill, Entrypoints cross-check) + 4 tabs with 100-card pagination & context badge tooltips: **Flows** (3-step **Multi-Hop Chains** cards above 1-hop flows, `This File`, `×N` badges, `omittedWildcardFlows` footnote), **Findings**, **URLs** (reactive classifier, `Hide Safe`, bold hostnames, explicit `http(s)://` **Open** button incl. Threats, click-to-copy, Watchlist/Whitelist JSON manager), and **Search** (Permission Audit banner, `Collapse All / Expand All`, collapsible file cards with `200+` caps & 4-hit preview toggle).

---

## 7. Data Contract (`AnalysisReport` — `schemaVersion: "0.3.0"`)
- `schemaVersion`: `"0.3.0"`
- `runtime`: `"worker" | "main-thread-fallback"`
- `metadata`: `{ fileName, format ("CRX3"|"CRX2"|"ZIP"|"FOLDER"), sha256, packageBytes, strippedWrapperDir, manifestParseStatus, name, rawName, description, version, manifestVersion, defaultLocale, permissions[], optionalPermissions[], hostPermissions[], optionalHostPermissions[], externallyConnectable, chromeSettingsOverrides, contentScriptMatches[], dnrRulePaths[], manifestEntrypoints[], dnrSummary, permissionUsage }`
  - `permissionUsage[perm]`: `{ permission, count, jsCount, fileCount, dnrStaticRules, isImplicit, implicitReason, regexPattern }`
- `manifest`: raw parsed `manifest.json` object (or `{}`)
- `files[]`: `{ path, isBinary, isWasm, bytes, compressedBytes, magicHex, content, rawContent, skippedReason (null | "exceeds_single_text_limit" | "binary_magic_skipped_size"), contexts[], isManifestEntrypoint, parseMode, formatTier, normalizationMode, deobfuscationStats, isMinified, forceScanned, sinks[], isVendor, isLocale, isMeta, isIgnoredByGlob, noiseReason, entropy, highEntropy, isObfuscated, obfuscationReasons[], hasTrojanApi, trojanMatches[], priorityGroup }`
- `endpoints[]`: `{ id, file, line, column, context, channel, role, api, keys[], nearbySinks[], handlerStartLine, handlerEndLine, snippet }`
- `flows[]`: `{ id, channel, key, risk, reason, sender, receiver, occurrences }`
- `flowChains[]`: `{ id, risk, route, reason, hop1: { channel, key, sender, receiver }, hop2: { channel, key, sender, receiver }, targetSinks[] }`
- `findings[]`: `{ id, severity, ruleId, file, line, context, message }`
- `urls[]` & `cssUrls[]`: `{ url, file, line, context }` (classified reactively by `urlClassifier.js`)
- `stats`: `{ totalEntries, textFiles, binaryFiles, wasmFiles, vendorFiles, localeFiles, trojanVendorFiles, obfuscatedFiles, jsFilesParsed, looseFallbacks, skippedOversizedJs, skippedVendorJs, tier1AFiles, tier1BFiles, tier2Files, tier3Files, normalizedFiles, forceScannedFiles, cssUrlCount, dnrRulesets, dnrTotalRules, omittedWildcardFlows, durationMs }`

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
17. **`.github/workflows/deploy.yml` (YAML/Action versions):** Preserved working action tags and indentation; updated only the rolling release upload artifact to `charlotte-offline.html` and added `npm test` gate.
18. **`src/worker/workerClient.js` (Worker/fallback parity):** Forwarded `permissionUsage` and `flowChains` in the `FILE_UPDATED` worker resolver.
19. **`src/engine/urlClassifier.js` (dotless watchlist entries + XFA schemas):** Added `!rule.includes(".")` substring matching in `matchesCustomRuleList()` and added `"xfa.org"` to `XML_NAMESPACE_HOSTS`.
20. **`package.json` + `src/engine/crxUnpacker.js` (`fflate` CVEs & large CRX):** Upgraded `fflate` to `^0.8.3` (`CVE-2026-45820`); added in-place pure-JS SHA-256, selective decompression (`1 GB` declared / `300 MB` inflated / `>256 KB` uninflated binaries / `RATIO_CHECK_MIN_BYTES = 512 KB`), manifest-first DNR peek (fixing extensionless UUID DNR rulesets), and `__proto__`/`..` path hardening.
21. **`src/engine/astAnalyzer.js` (`Object.prototype` crash fix & template URLs):** Converted `CHROME_NAMESPACE_METHODS` to `Map<string, Set<string>>` (fixing `allowedMembers.has is not a function`), added `Object.hasOwn` in `walkSimple()`, capped `resolveMemberPath()` at depth `64`, guarded sparse `acorn-loose` arguments, and split adjacent `TemplateLiteral` URLs on protocol boundaries.
22. **`src/engine/vendorAndEntropy.js` (framework-wrapped Lottie):** Broadened `HASHED_VENDOR_FILE_RE` to catch `vue3-lottie` / `react-lottie` bundles alongside `pdf.worker`, `monaco`, and `tesseract`.
23. **`tests/engine.test.js` (engine return-shape alignment):** Aligned fixture assertions to exact engine contracts (`classifyFile(entry, opts)`, `normalizeJavaScriptTier1A().content`, `searchCachedFiles` `isRegex`/`groups`, `stripMediaBase64().text`, `exportChunkedGeminiXml(report, opts).parts`).
24. **`src/engine/runPipeline.js` (promoted entrypoint Trojan banner suppression):** Cleared `hasTrojanApi` / `trojanMatches` when `isManifestEntrypoint` is true so promoted `vendor/` entrypoints aren't flagged as "skipped vendor".
25. **`src/components/CodeViewer.jsx` (`[` / `]` filter sync):** Included `sinkSeverityFilter` / `activeStepList` in the `[` / `]` keyboard listener dependency array so stepping stays synced with active Sinks drawer filters.

---

## 9. Unified Milestone Roadmap
- **v0.1.0 (Complete & Tagged):** Working vertical slice verified across `dev`, `build:pwa`, and `build:offline` (`file://`).
- **v0.2.0 (Complete & Tagged):** Priority Explorer, 4-tier AST normalizer, MV3 DNR auditor, Global Search, custom `Ctrl+F`, Sinks drawer, splitters, shortcuts, and chunked Gemini XML exporter + `ExportModal.jsx`.
- **v0.3 (Active on `v0.3-changes`):**
  - **Phase 3A (Complete & Verified):** **Charlotte** rebrand, offline reactive `urlClassifier.js` + Watchlist/Whitelist JSON manager + `TemplateLiteral` URLs, clickable Manifest Permission audit pills (`permissionApiMap.js`), non-starving `200+` Global Search UI, Explorer `>= 50 KB` size badges, and Deep Deobfuscate UI polish.
  - **Phase 3A.5 (Complete & Verified):** `fflate ^0.8.3` CVE fix, selective decompression for 250 MB+ official `.crx` files, in-place SHA-256, manifest-first DNR peek (+ folder parity), polyfill-aware AST & permission matching (`Map`-hardened), `caseSensitive: true` audit parity, same-context `storage` suppression + deduplication + global `60`-flow wildcard cap, compact 1-line XML flows (`includeInfoFlows: false` default), `.svg` -> `noise_assets` + `SVG_ACTIVE_CONTENT`, `localization/` + hashed worker vendor rules, `xfa.org` safelist, 100-card `TriagePanel` pagination, and deduplicated `CodeViewer` banners.
  - **Phase 3B (Complete & Verified):** Vitest security fixture suite (`tests/engine.test.js`, 20/20 passing) + CI `npm test` gate; Vite/CRXJS bounded thin-loader propagation, primary-context precedence, unreferenced HTML `UI` tagging, manifest-declared `vendor/` entrypoint promotion, and selective `4 MB` SW/entrypoint auto-AST cap; pre-dedupe 2-hop **Multi-Hop Flow Chain Stitching** (`flowLinker.js`, `<multi_hop_chains>` XML, 3-step `TriagePanel` cards); `contextMeta.js` tooltips, color-coded Explorer file-type icons, strict `http(s)://` **Open** links, filter-synced `Sinks: X/Y` counter + `Wrapped` flash, and adjacent `TemplateLiteral` URL splitting.
  - **Phase 3C (Next Up — Final `v0.3` Phase):** `eslint-scope` + `eslint-visitor-keys` via lazy on-demand `INDEX_SYMBOLS` worker RPC (`<= 1.2 MB`, strict-only AST, 3-file LRU, clone-safe flat `{ defs, refs }` table) powering unified **token-first `Ctrl+Click` / `Cmd+Click`** (local Go-to-Definition / Find References + cross-context flow counterpart jump + 2-section wrapper popover), `Compartment`-mounted clickable **`⇄` Flow Gutter**, **`← / →` (`Alt+Left` / `Alt+Right`) jump history**, and a clean **2-row 1366px `CodeViewer` header**.
  - *(Dropped intentionally: inline CodeMirror `Decoration.widget` flow pills.)*
- **v1.0+:** `@replit/codemirror-minimap` risk ticks, lazy `<img src={blobUrl}>` image/SVG previews (<= 256 KB) in `BinaryForensicCard`, optional Light/Dark theme switcher, Extension Update Diff Mode (`prev.crx` vs `next.crx`), and opt-in zero-exfiltration AI workflow integrations.

---

## 10. Complete Change Log
- **2026-12-05 — Architecture & v0.1.0:** Dual-mode Vite PWA + offline HTML architecture; vertical slice verified across all 3 modes, tagged `v0.1.0`, GitHub Actions CI/CD live.
- **2026-12-06 — v0.2.0 (Phases A–D):** Delivered Priority Explorer, 4-tier AST normalizer, MV3 DNR auditor, custom `Ctrl+F`, Global Search, splitters, shortcuts, and chunked Gemini XML exporter + `ExportModal.jsx`; merged to `main` and tagged `v0.2.0`.
- **2026-12-06 — v0.3 Phase 3A Complete (Batches 3A1–3A2):** Rebranded to **Charlotte** (`v0.3.0`, `charlotte-offline.html`), built reactive offline `urlClassifier.js` + Watchlist/Whitelist manager + `TemplateLiteral` URL extraction, `permissionApiMap.js` + clickable manifest permission audit pills, non-starving `200+` collapsible Global Search, Explorer `>= 50 KB` size badges, and Deep Deobfuscate polish; applied Fixes #17–#19.
- **2026-12-07 — v0.3 Phase 3A.5 Complete (Hardening & Signal Cleanup):** Upgraded `fflate` to `^0.8.3`, added selective decompression for 250 MB+ official `.crx` files, in-place pure-JS SHA-256, manifest-first DNR peek (`.crx` + folder parity), polyfill-aware AST/permission matching (`Map`-hardened), `caseSensitive: true` permission audit parity, same-context `storage` suppression + edge deduplication + global `60`-flow wildcard cap, compact 1-line XML flows (`includeInfoFlows: false`), `.svg` -> `noise_assets` + `SVG_ACTIVE_CONTENT`, `localization/` + hashed worker vendor matchers, `xfa.org` safelist, 100-card `TriagePanel` pagination, and non-stacking `CodeViewer` banners; applied Fixes #20–#22.
- **2026-12-07 — v0.3 Phase 3B Complete (Vitest, Context/Entrypoint Upgrades, Multi-Hop Chains & UX Polish):** Added `vitest` + 20 security regression fixtures (`tests/engine.test.js`) + CI `npm test` gate; shipped strict primary-context precedence, bounded thin-loader propagation, unreferenced HTML `UI` tagging, manifest-declared `vendor/` entrypoint promotion, selective `4 MB` SW AST cap, and pre-dedupe 2-hop `stitchMultiHopFlows()` (`<multi_hop_chains>` XML + 3-step `TriagePanel` cards); added `contextMeta.js` tooltips, color-coded Explorer icons, strict `http(s)://` **Open** links, filter-synced `Sinks: X/Y` counter + `Wrapped` flash, and adjacent template URL splitting; applied Fixes #23–#25; verified cleanly across `npm test` (20/20), `dev`, `build:pwa`, and `build:offline` (`file://`).