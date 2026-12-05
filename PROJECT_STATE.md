# CRX Security Workbench — Project State (v0.1.0 Baseline)

## 1. Current Status & Verification
- **Milestone:** **v0.1.0 Complete** (Working End-to-End Vertical Slice)
- **Completed:**
  - Architecture design & 7-point adversarial pre-build audit
  - **Batch 1:** Project scaffold, `package.json`, dual-mode `vite.config.js`, `index.html`, `src/index.css`, `npm install`
  - **Batch 2:** All 6 `src/engine/*` analysis modules + 2 `src/worker/*` RPC files
  - **Batch 3:** Zustand store (`useWorkbenchStore.js`), React 19 entrypoint (`main.jsx`), 3-pane UI (`App.jsx`, `TopBar.jsx`, `PackageExplorer.jsx`, `CodeViewer.jsx`, `TriagePanel.jsx`)
- **Verified Working In All 3 Modes:**
  - `npm run dev` (local Vite dev server)
  - `npm run build:pwa` + `npm run preview` (primary HTTPS Static PWA build in `dist/`)
  - `npm run build:offline` (air-gapped single-file HTML in `dist-offline/index.html` opened directly via `file://`)
- **Next Steps:**
  1. Lock this exact state with Git tag `v0.1.0` and enable **Template repository** on GitHub.
  2. Add `.github/workflows/deploy.yml` to auto-publish the HTTPS PWA (GitHub Pages) + downloadable `crx-workbench-offline.html` (GitHub Release).
  3. Test on real extensions on the office Chromebook, log issues/friction in `CHANGES.md`, then iterate on branch `v0.2-changes`.

---

## 2. How the Source Code Works (Plain-English Reading Guide)

Think of the codebase as **three completely separate layers**. You never have to understand all 19 files at once—each layer has one job:

1. **The Brain (`src/engine/`):** Pure JavaScript with zero React and zero HTML. You give it raw `.crx`/`.zip` bytes (`ArrayBuffer`), and it hands back a plain JSON object called `AnalysisReport` containing all unpacked files, security findings, cross-context flows, and URLs.
2. **The Bridge (`src/worker/` + `src/store/`):**
   - `src/worker/` runs the Brain in a background browser thread (**Web Worker**) so Chrome never freezes on big files. If `file://` blocks background workers, it automatically falls back to running on the main thread in tiny chunks.
   - `src/store/useWorkbenchStore.js` is the app's **shared memory board** (Zustand). Every screen reads from and writes to this one store instead of passing props through five components.
3. **The Screen (`src/components/` + `src/App.jsx`):** Thin React UI panels that simply display whatever is currently sitting in `useWorkbenchStore`.

### What Happens When You Drop a `.crx` File (Step-by-Step Trace)
1. **`App.jsx`** catches the file drop (or file picker click) and calls `analyzeFile(file)` in **`useWorkbenchStore.js`**.
2. **`useWorkbenchStore.js`** reads the file into raw bytes (`file.arrayBuffer()`) and calls `analyzePackage()` in **`workerClient.js`**.
3. **`workerClient.js`** sends a quick `PING` to **`analysisWorker.js`** (1.5s timeout). Once it gets `PONG`, it transfers the bytes zero-copy to the worker. (If `PING` fails on `file://`, it calls `runPipeline()` directly on the main thread instead.)
4. **`runPipeline.js`** runs the 5 engine stages in order:
   - **`crxUnpacker.js`**: Computes SHA-256 hash, strips the `Cr24` CRX2/CRX3 header to find the ZIP payload, unzips text files via `fflate` (enforcing ZIP-bomb size caps), and logs binary/WASM metadata + first 16 magic hex bytes without decoding binaries as text.
   - **`manifestAuditor.js`**: Reads `manifest.json` + `_locales/.../messages.json` (resolving `__MSG_*__` names), tags every file with its Chrome execution context (`SW`, `CS_ISOLATED`, `CS_MAIN`, `UI`, `SANDBOX`, `WAR`), follows `<script src="...">` inside HTML pages, and flags risky manifest permissions/CSPs.
   - **`astAnalyzer.js`**: For each JS file under 2 MB, parses the code into a syntax tree (**AST**) using `acorn` (falling back to `acorn-loose`, then regex if malformed). Pass 1 records `chrome`/`browser` variable aliases and wrapper functions; Pass 2 finds sensitive sinks (`eval`, `fetch`, `chrome.cookies`, etc.), messaging bridges, missing `event.origin` checks, external URLs, and dynamic `executeScript`/`offscreen` targets.
   - **`runPipeline.js`** applies any dynamically discovered contexts (`executeScript` / `offscreen.createDocument`) back onto those files and endpoints.
   - **`flowLinker.js`**: Matches message senders to receivers across all 5 Chrome bridge channels by routing key (`type`, `action`, `cmd`, etc.) and grades each flow from `CRITICAL` to `INFO`.
5. The finished **`AnalysisReport`** travels back to **`useWorkbenchStore.js`**, which auto-checks all non-binary files, estimates Gemini tokens via **`xmlExporter.js`**, and opens `manifest.json`.
6. The 3 UI panes render automatically:
   - **`PackageExplorer.jsx`** builds the left folder tree from `report.files`.
   - **`CodeViewer.jsx`** loads the active file into CodeMirror 6, paints orange/red sink lines + gutter dots, and shows a forensic metadata card if you click a binary/WASM file.
   - **`TriagePanel.jsx`** displays Flows, Findings, and URLs. Clicking any hop button calls `jumpToLocation(file, line)` in the store, which tells **`CodeViewer.jsx`** to switch files, scroll to that line, and paint it blue.
   - **`TopBar.jsx`** calls `buildXmlBundle()` → **`xmlExporter.js`** to package the report + checked files into a CDATA-safe `.txt` file for Gemini.

### Recommended Order to Read the Codebase
If you want to read the code from easiest to hardest, open the files in this order:
1. **`index.html` → `src/main.jsx` → `src/App.jsx`** (see how the page boots and lays out the 3 panes).
2. **`src/store/useWorkbenchStore.js`** (the central state and every user action in one 170-line file).
3. **`src/engine/runPipeline.js`** (the master checklist showing the exact order the engine runs).
4. **`src/engine/crxUnpacker.js` → `manifestAuditor.js` → `flowLinker.js` → `xmlExporter.js`** (clean, self-contained data modules).
5. **`src/engine/astAnalyzer.js`** (the deepest logic—how JS syntax trees are walked to find sinks and bridges).
6. **`src/worker/analysisWorker.js` → `src/worker/workerClient.js` → `vite.config.js`** (how the background worker and dual PWA/offline builds work).
7. **`src/components/TopBar.jsx` → `PackageExplorer.jsx` → `TriagePanel.jsx` → `CodeViewer.jsx`** (`CodeViewer.jsx` is the most complex UI file due to CodeMirror 6's `StateField` decoration API).

---

## 3. Project Origin & Architecture Decisions
- **Discarded Prototype (`crx-reviewer.html`):** Early single-file HTML using CDN UMD scripts (`ace-builds`, `fflate`, `acorn`, `js-beautify`) over `file://`. Replaced because `file://` blocks ES modules and external workers, and manual DOM code does not scale cleanly.
- **Locked Dual-Output Architecture:** Single modular Vite + React codebase compiling into two outputs:
  1. **Primary Runtime — HTTPS Static PWA (`npm run build:pwa`):** Hosted on `github.io` / `pages.dev` (confirmed accessible on work network). Caches offline via Workbox Service Worker.
  2. **Air-Gapped Backup — Single-File Offline HTML (`npm run build:offline`):** Built via `vite-plugin-singlefile` into `dist-offline/index.html` for direct `file://` double-click on locked-down Chromebooks with zero CDNs.
- **Key Adversarial Audit Decisions (Baked In Before Coding):**
  - **Dropped `comlink` & `vite-plugin-comlink`:** `vite-plugin-comlink` v3 removed inline worker support, breaking `file://` builds. Replaced with native Promise RPC (`workerClient.js`).
  - **Mode-Specific CSP:** `connect-src 'none'` breaks Workbox precaching in PWA mode, while `script-src 'self'` blocks inlined scripts in offline mode. Solved by injecting mode-specific CSP via `modeCspPlugin`.
  - **Opaque-Origin Hashing:** `crypto.subtle` is `undefined` inside `file://` workers; `crxUnpacker.js` falls back automatically to pure-JS SHA-256.
  - **Strict-Only AST Transforms (v0.2+):** Never pass `acorn-loose` ASTs into `astring` or `eslint-scope` (incomplete/dummy nodes crash both).

---

## 4. Environment & Locked Stack
- **Dev Machine:** Windows PowerShell — `C:\Users\potta.rahul\Desktop\crx-security-workbench`
- **Runtime:** Node `v26.14.0`, npm `11.21.3` (requires Node >= 20.19.0 for Vite 8)
- **Production Dependencies (`package.json`):**
  - UI & State: `react` ^19.3.1, `react-dom` ^19.3.1, `zustand` ^5.1.0, `lucide-react` ^1.88.0
  - Editor: `codemirror` ^6.0.2, `@codemirror/view` ^6.44.0, `@codemirror/state` ^6.7.6, `@codemirror/commands` ^6.11.2, `@codemirror/language` ^6.13.1, `@codemirror/search` ^6.7.3, `@codemirror/theme-one-dark` ^6.1.3, `@codemirror/lang-javascript` ^6.2.5, `@codemirror/lang-json` ^6.0.2, `@codemirror/lang-html` ^6.4.12, `@codemirror/lang-css` ^6.3.1
  - Engine: `fflate` ^0.8.2, `acorn` ^8.15.0, `acorn-walk` ^8.3.4, `acorn-loose` ^8.4.0
- **Dev Dependencies:**
  - `vite` ^8.4.0, `@vitejs/plugin-react` ^6.3.0, `tailwindcss` ^4.3.5, `@tailwindcss/vite` ^4.3.5, `vite-plugin-pwa` ^2.0.0, `vite-plugin-singlefile` ^2.3.4
- **npm Scripts:**
  - `npm run dev` → `vite`
  - `npm run build:pwa` → `vite build --mode pwa` (outputs `dist/`)
  - `npm run build:offline` → `vite build --mode offline` (outputs `dist-offline/index.html`)
  - `npm run preview` → `vite preview --outDir dist`

---

## 5. Locked Architecture Rules & Guardrails
1. **Zero Exfiltration & Anti-XSS:** 100% client-side execution in browser RAM. Never use `dangerouslySetInnerHTML`.
2. **Mode-Isolated Dual Builds (`vite.config.js`):**
   - `pwa` mode: `VitePWA` (`injectRegister: "script"`), `worker.format: "es"`, outputs `dist/`, CSP uses `script-src 'self'`, `connect-src 'self'`, `worker-src 'self' blob:`, `manifest-src 'self'`.
   - `offline` mode: `viteSingleFile`, `worker.format: "iife"`, outputs `dist-offline/`, strips `<link rel="manifest">`, CSP uses auto-hashed `script-src 'sha256-...'`, `connect-src 'none'`, `worker-src blob:`.
3. **Worker Virtual Module (`virtual:analysis-worker`):** Resolves to `/src/worker/analysisWorker.js?worker` (dev/pwa) and `/src/worker/analysisWorker.js?worker&inline` (offline). `workerClient.js` enforces a 1.5s `PING`/`PONG` handshake before zero-copy `ArrayBuffer` transfer, falling back to chunked main-thread execution (`yieldToMain: true`) if `file://` blocks Blob workers.
4. **Offline CSP Script-Tag Safety:** Never put a raw literal closing script tag inside any JS string, regex, or comment so `modeCspPlugin`'s regex never splits early during `build:offline`.
5. **UI-Free Engine Layer:** `src/engine/` must stay 100% free of React and DOM APIs so it runs identically in Workers, main-thread fallback, and Vitest (v0.3).
6. **Zustand v5 + React 19 Selector Stability:** Always subscribe with atomic selectors (`useWorkbenchStore((s) => s.field)`) or `useShallow`; precompute derived objects (`tokenStats`) inside store mutations so selectors never return fresh object literals.
7. **CodeMirror 6 Safety:** Clamp all AST line numbers to `[1, doc.lines]`, deduplicate per line, sort strictly ascending before `RangeSetBuilder`, destroy `EditorView` cleanly on unmount/mode swap, and track loaded files by object reference (`activeFile`) rather than path string.
8. **CodeMirror CSS Contract (`src/index.css`):** `.cm-sink-line`, `.cm-critical-line`, `.cm-jump-line`, `.cm-sink-gutter`, `.cm-sink-dot`, `.cm-sink-dot-critical`.

---

## 6. Complete File Tree & Module Exports

### Root & Styles (Batch 1)
- `.gitignore` — Excludes `node_modules/`, `dist/`, `dist-offline/`, `.vite/`, `*.log`.
- `PROJECT_STATE.md` — Single source of truth for architecture, contracts, fixes, and reading guide.
- `package.json` — Scripts and aligned dependencies.
- `vite.config.js` — `virtual:analysis-worker`, mode-isolated PWA/SingleFile plugins, post-order CSP injector.
- `index.html` — Dark shell with inline SVG data-URI favicon (CSP injected at build time).
- `src/index.css` — Tailwind v4 import, dark scrollbars, CodeMirror highlight/gutter classes.

### Pure Analysis Engine & Worker RPC (Batch 2)
- `src/engine/crxUnpacker.js`
  - `UNPACK_LIMITS` (`10 MB` header, `80 MB` total unzipped, `5 MB` single text, `10 MB` binary magic cap, `10,000` entries)
  - `sha256Hex(bufferOrBytes): Promise<string>`
  - `unpackCrx(arrayBuffer): Promise<{ format, sha256, packageBytes, entries }>`
- `src/engine/manifestAuditor.js`
  - `normalizePath(rawPath)`, `resolveRelativePath(baseHtmlPath, refPath)`, `resolveLocaleMessage(rawValue, localeMessages)`, `propagateHtmlScriptContexts(htmlPath, htmlContent, contexts, contextMap)`, `auditManifest(manifest, rawEntries)`
- `src/engine/astAnalyzer.js`
  - `analyzeJavaScriptFile(filePath, code, primaryContext)`
- `src/engine/flowLinker.js`
  - `linkCrossContextFlows(endpoints)`
- `src/engine/xmlExporter.js`
  - `estimateTokens(text)`, `estimateSelectedTokens(report, selectedPaths)`, `exportGeminiXml(report, options)`
- `src/engine/runPipeline.js`
  - `runPipeline(arrayBuffer, options)`
- `src/worker/analysisWorker.js` — Handles `PING` -> `PONG` and `ANALYZE` -> `PROGRESS`/`RESULT`/`ERROR`.
- `src/worker/workerClient.js`
  - `analyzePackage(arrayBuffer, options)`, `terminateAnalysisWorker()`

### Store & 3-Pane Workbench UI (Batch 3)
- `src/store/useWorkbenchStore.js`
  - Export: `useWorkbenchStore`
  - State: `report`, `runtime`, `isAnalyzing`, `progress`, `error`, `selectedPaths`, `tokenStats`, `activePath`, `jumpTarget`, `rightTab`, `fileFilter`
  - Actions: `analyzeFile(file)`, `clearError()`, `setActivePath(path)`, `jumpToLocation(path, line)`, `setRightTab(tab)`, `setFileFilter(value)`, `toggleFileSelection(path)`, `selectAllText()`, `selectFlowsAndFindings()`, `selectNone()`, `buildXmlBundle()`
- `src/main.jsx` — React 19 `StrictMode` root mount.
- `src/App.jsx` — 3-pane layout, global drag-and-drop overlay, progress bar, error banner, empty upload dropzone, worker unmount cleanup.
- `src/components/TopBar.jsx` — Upload button, package metadata + click-to-copy SHA-256 + Worker/Fallback badge, live token counter, Copy XML (with `file://` clipboard fallback), Download XML (`.txt`).
- `src/components/PackageExplorer.jsx` — `<details>` folder tree, context/BIN/WASM/parseMode/sink badges, path search, *All Text* / *Flows & Findings* / *None* presets.
- `src/components/CodeViewer.jsx` — Read-only CodeMirror 6 viewer (`oneDark`, JS/TS/JSON/HTML/CSS modes, `Ctrl+F`, `StateField` line highlights + gutter dots, scrollable Sink Jump Bar, click-to-jump), `BinaryForensicCard`, 5 MB oversized text guard.
- `src/components/TriagePanel.jsx` — Manifest Surface summary + tabbed **Flows** (risk filter pills + `FROM`/`TO` jumps), **Findings**, and **URLs** inspector.

---

## 7. Data Contract (`AnalysisReport` — `schemaVersion: "0.1.0"`)
- `schemaVersion`: `"0.1.0"`
- `runtime`: `"worker" | "main-thread-fallback"`
- `metadata`: `{ fileName, format, sha256, packageBytes, name, rawName, description, version, manifestVersion, defaultLocale, permissions[], optionalPermissions[], hostPermissions[], externallyConnectable, contentScriptMatches[], dnrRulePaths[] }`
- `manifest`: raw parsed `manifest.json` object
- `files[]`: `{ path, isBinary, isWasm, bytes, compressedBytes, magicHex, content (string|null), skippedReason (string|null), contexts[], parseMode ("strict"|"loose"|"regex-fallback"|"skipped-size"|"non-js"|"binary"), sinks[] }`
  - `sink`: `{ line, column, label, category ("RHC/EVAL"|"CHROME_API"|"NETWORK"|"DOM"|"BRIDGE"), severity, snippet }`
- `endpoints[]`: `{ id, file, line, column, context, channel, role ("sender"|"receiver"), api, keys[], nearbySinks[], snippet }`
- `flows[]`: `{ id, channel, key, risk ("CRITICAL"|"HIGH"|"MEDIUM"|"INFO"), reason, sender, receiver }`
- `findings[]`: `{ id, severity ("CRITICAL"|"HIGH"|"MEDIUM"|"LOW"), ruleId, file, line, context, message }`
- `urls[]`: `{ url, file, line, context }`
- `stats`: `{ totalEntries, textFiles, binaryFiles, wasmFiles, jsFilesParsed, looseFallbacks, skippedOversizedJs, durationMs }`

### Active Edge-Case Guards in v0.1.0
- **ZIP-bomb double verification:** Checks both declared `originalSize` and actual inflated `byteLength`; flags NUL bytes in misnamed text files and WASM magic `00 61 73 6D`.
- **Wildcard flow cap:** Skips wildcard-only `storage` links and caps `*` -> `*` edges to 8 per receiver across distinct contexts.
- **Dynamic context propagation:** Updates target file contexts from `chrome.scripting.executeScript`, `chrome.tabs.executeScript`, and `chrome.offscreen.createDocument` (including HTML `<script src>` inside offscreen pages).
- **2 MB auto-AST cap:** JS files over 2 MB are marked `skipped-size` with a `LOW` finding.
- **Monotonic run & jump counters:** `activeRunCounter` blocks stale worker callbacks; `jumpTarget.nonce` lets repeated clicks on the same `(file, line)` re-center CodeMirror.

---

## 8. Errors, Issues & All Manual Fixes Log

### Setup & Environment Issues Resolved
- **PowerShell execution policy:** Enabled local npm scripts via `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`.
- **`npm install` `ENOENT` on `package.json`:** Folder initially contained only `src/` and a stray 101-byte `package-lock.json`. Removed lockfile, created `src` subfolders via PowerShell `New-Item`, saved Batch 1 files, and installed 385 packages cleanly.
- **`npm audit` 4 moderate warnings (`glob` / `minimatch`):** Build-time only inside `vite-plugin-pwa` → `workbox-build` (`devDependencies`); never bundled into the browser app. **Never run `npm audit fix --force`** (downgrading `vite-plugin-pwa` to `1.1.0` breaks Vite 8).

### Manual Code Fixes Applied (Do Not Revert)
1. **`src/index.css`:** Fixed malformed `- {` selector (Markdown bullet typo) to `* {` so Tailwind CSS v4 compiles cleanly.
2. **`vite.config.js` (`modeCspPlugin`):** Changed `generateBundle` to `generateBundle: { order: "post", handler(_outputOptions, bundle) { ... } }` so SHA-256 script hashing runs *after* `vite-plugin-singlefile`'s post-order inlining hook.
3. **`vite.config.js` (`analysisWorkerVirtualPlugin`):** Removed unused `path`/`fileURLToPath` imports and switched the virtual worker import to root-relative `"/src/worker/analysisWorker.js"` to avoid Windows `C:/` URL-scheme errors in Vite 8 / Rolldown.
4. **`src/engine/astAnalyzer.js` (`window.postMessage` detection):** `normalizeApi()` strips `"window."`/`"self."`/`"globalThis."`, turning `window.postMessage()` into `"postMessage"`. Updated `detectWrapperBody()` and Section D (`Window postMessage Bridge`) to match `api === "postMessage"` alongside `"window.postMessage"` and `".postMessage"`.
5. **`src/components/CodeViewer.jsx` (stale file bug on 2nd upload):** Changed `loadedFileRef.current !== activeFile.path` to `loadedFileRef.current !== activeFile` (object reference check) so uploading a second extension refreshes `manifest.json` instead of showing the previous extension's manifest.
6. **`src/store/useWorkbenchStore.js` (stale jump highlight):** Updated `setActivePath()` to clear `jumpTarget: null` so manually clicking a file in Package Explorer does not re-scroll to an earlier jump line.
7. **`src/components/TopBar.jsx` (download reliability on `file://`):** Wrapped `URL.revokeObjectURL(url)` in `setTimeout(() => URL.revokeObjectURL(url), 1000)` inside `handleDownloadXml` so local downloads never cancel prematurely.

---

## 9. Milestone Roadmap
- **v0.1.0 (Complete & Tagged):** Verified end-to-end prototype on `dev`, `build:pwa`, and `build:offline` (`file://`), ready to use as a reusable GitHub Template and CI/CD baseline.
- **v0.1.x (Real-World Bug/UX Pass):** Track problems spotted during live office Chromebook testing in `CHANGES.md` and patch on branch `v0.2-changes`.
- **v0.2:** `astNormalizer.js` (custom 50-line bottom-up transformer + `astring`, strict-only `<= 500 KB`), `vendorAndEntropy.js` (library auto-uncheck + Shannon entropy + 3-tier size caps), MV3 `declarativeNetRequest` static JSON ruleset auditor, global cross-file regex/literal search, canonical Normalized vs. Raw line orientation.
- **v0.3:** `eslint-scope` + `eslint-visitor-keys` (`ranges: true`, `ecmaVersion: 2024`, strict-only + fallback), multi-hop flow chain stitching (`CS_MAIN → CS_ISOLATED → SW`), Vitest security fixture suite (`tests/engine.test.js`).
- **v1.0:** CodeMirror minimap risk ticks & inline flow jump widgets, `ExportModal.jsx` with Gemini review prompt prependers, full PWA offline audit, automated CI test gate on every push.

---

## 10. Complete Change Log
- **2026-12-05 — Architecture & Adversarial Audit:** Pivoted from hand-coded `file://` HTML to Vite PWA + compiled offline HTML dual build; resolved 7 pre-build failure points (native Worker RPC, dual CSP, opaque SHA-256, AST fallbacks, tiered caps, DNR/binary/search essentials).
- **2026-12-05 — v0.1 Batch 1:** Created project scaffold and base config (`package.json`, `vite.config.js`, `index.html`, `src/index.css`); resolved PowerShell execution policy and `ENOENT` setup issues; applied Fixes #1 and #2; verified `npm install`.
- **2026-12-05 — v0.1 Batch 2:** Implemented 6 pure engine modules and 2 Web Worker RPC files (`crxUnpacker`, `manifestAuditor`, `astAnalyzer`, `flowLinker`, `xmlExporter`, `runPipeline`, `analysisWorker`, `workerClient`); applied Fixes #3 and #4.
- **2026-12-05 — v0.1 Batch 3 & Verification:** Implemented Zustand v5 store and React 19 3-pane CodeMirror 6 UI (`useWorkbenchStore`, `main`, `App`, `TopBar`, `PackageExplorer`, `CodeViewer`, `TriagePanel`); applied Fixes #5, #6, and #7; verified working cleanly across `npm run dev`, `npm run build:pwa` + `preview`, and `npm run build:offline` (`file://`).