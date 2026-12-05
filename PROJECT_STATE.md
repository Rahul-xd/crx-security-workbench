# CRX Security Workbench — Project State

## 1. Current Status
- **Active Milestone:** v0.1 (Working End-to-End Prototype)
- **Completed:**
  - Architecture design & adversarial pre-build audit
  - **Batch 1:** Project scaffold, `package.json`, dual-mode `vite.config.js`, `index.html`, `src/index.css`, `npm install`, Git init
  - **Batch 2:** All 6 `src/engine/*` modules + 2 `src/worker/*` RPC files + local bug fixes
- **Next Up:** **Batch 3** (`src/store/useWorkbenchStore.js`, `src/main.jsx`, `src/App.jsx`, `TopBar.jsx`, `PackageExplorer.jsx`, `CodeViewer.jsx`, `TriagePanel.jsx`, and `dev` + `build:pwa` + `file://` verification)

---

## 2. Project Origin & Architecture Decisions
- **Original Prototype (Discarded):** Hand-coded single-file `crx-reviewer.html` using CDN UMD scripts (`ace-builds`, `fflate`, `acorn`) over `file://`. Dropped because `file://` blocks ES modules and external workers, and manual DOM state doesn't scale.
- **Final Architecture (Locked):** 100% client-side, zero-backend **Vite + React** workbench built from one codebase into two outputs:
  1. **Primary Runtime — HTTPS Static PWA (`npm run build:pwa`):** Hosted on `github.io` / `pages.dev` (confirmed unblocked on target network). Caches offline via Workbox Service Worker.
  2. **Air-Gapped Backup — Single-File Offline HTML (`npm run build:offline`):** Compiled via `vite-plugin-singlefile` into `dist-offline/index.html` so it opens directly over `file://` with zero CDNs.
- **Key Adversarial Audit Decisions (Baked In Before Coding):**
  - **Cut `comlink` & `vite-plugin-comlink`:** `vite-plugin-comlink` v3 dropped inline worker support, breaking `file://` builds. Replaced with a lightweight native Promise RPC client (`workerClient.js`).
  - **Mode-Specific CSP:** `connect-src 'none'` breaks Workbox precaching in PWA mode, while `script-src 'self'` blocks inlined scripts in offline mode. Solved via `modeCspPlugin` injecting distinct policies per mode.
  - **Opaque-Origin Hashing:** `crypto.subtle` is `undefined` inside `file://` workers; `crxUnpacker.js` uses `crypto.subtle` with a pure-JS SHA-256 fallback.
  - **Strict-Only AST Transforms (v0.2+):** Never pass `acorn-loose` ASTs into `astring` or `eslint-scope` (incomplete/dummy nodes crash both).

---

## 3. Environment & Locked Stack
- **Machine / Path:** Windows PowerShell — `C:\Users\potta.rahul\Desktop\crx-security-workbench`
- **Runtime:** Node `v26.14.0`, npm `11.21.3` (requires Node >= 20.19.0 for Vite 8)
- **Production Dependencies (`package.json`):**
  - UI & State: `react` ^19.3.1, `react-dom` ^19.3.1, `zustand` ^5.1.0, `lucide-react` ^1.88.0
  - Editor: `codemirror` ^6.0.2, `@codemirror/view` ^6.44.0, `@codemirror/state` ^6.7.6, `@codemirror/commands` ^6.11.2, `@codemirror/language` ^6.13.1, `@codemirror/search` ^6.7.3, `@codemirror/theme-one-dark` ^6.13.1 (`^6.1.3` in package.json), `@codemirror/lang-javascript` ^6.2.5, `@codemirror/lang-json` ^6.0.2, `@codemirror/lang-html` ^6.4.12, `@codemirror/lang-css` ^6.3.1
  - Engine: `fflate` ^0.8.2, `acorn` ^8.15.0, `acorn-walk` ^8.3.4, `acorn-loose` ^8.4.0
- **Dev Dependencies:**
  - `vite` ^8.4.0, `@vitejs/plugin-react` ^6.3.0, `tailwindcss` ^4.3.5, `@tailwindcss/vite` ^4.3.5, `vite-plugin-pwa` ^2.0.0, `vite-plugin-singlefile` ^2.3.4
- **Scripts:** `dev` (`vite`), `build:pwa` (`vite build --mode pwa`), `build:offline` (`vite build --mode offline`), `preview` (`vite preview --outDir dist`)

---

## 4. Locked Architecture & Guardrails
1. **Zero Exfiltration:** All `.crx`/`.zip` unpacking, AST parsing, and XML bundling run exclusively in browser RAM. Never use `dangerouslySetInnerHTML`.
2. **Mode-Isolated Dual Builds (`vite.config.js`):**
   - `pwa` mode: `VitePWA` (`injectRegister: "script"`), `worker.format: "es"`, outputs `dist/`, CSP uses `script-src 'self'` and `connect-src 'self'`.
   - `offline` mode: `viteSingleFile`, `worker.format: "iife"`, outputs `dist-offline/`, strips `<link rel="manifest">`, CSP uses auto-hashed `script-src 'sha256-...'` and `connect-src 'none'`.
3. **Worker Virtual Module (`virtual:analysis-worker`):**
   - Resolves to `/src/worker/analysisWorker.js?worker` (dev/pwa) and `/src/worker/analysisWorker.js?worker&inline` (offline).
   - `workerClient.js` completes a 1.5s `PING`/`PONG` handshake **before** zero-copy `ArrayBuffer` transfer so the buffer never detaches if `file://` blocks Blob workers, automatically falling back to chunked main-thread execution (`yieldToMain: true`).
4. **Offline CSP Script-Tag Safety:** Never write a raw literal closing script tag inside any JS string, regex, or comment (split it if needed) so `modeCspPlugin`'s script-hashing regex never terminates early during `build:offline`.
5. **UI-Free Engine Layer:** `src/engine/` must have zero React or DOM imports so it runs identically in Workers, main-thread fallback, and Vitest (v0.3).
6. **CodeMirror CSS Contract (`src/index.css`):** Pre-defined classes ready for Batch 3 (`CodeViewer.jsx`): `.cm-sink-line`, `.cm-critical-line`, `.cm-jump-line`, `.cm-sink-gutter`, `.cm-sink-dot`, `.cm-sink-dot-critical`.
7. **Zustand v5 Selector Stability:** Always use atomic selectors (`useWorkbenchStore((s) => s.field)`) or `useShallow` from `zustand/react/shallow`—never return unmemoized object/array literals from selectors (triggers infinite re-render loops in Zustand v5 + React 19).
8. **CodeMirror 6 Position Safety:** Clamp all AST line numbers to `[1, doc.lines]`, convert to character offsets via `doc.line(n).from`, and deduplicate/sort ascending before building `Decoration.line` or `GutterMarker` sets.

---

## 5. Errors, Issues & Manual Fixes Log

### Setup & Environment Issues Resolved
- **PowerShell script restriction:** Enabled local npm scripts via `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`.
- **`npm install` `ENOENT` on `package.json`:** Initial folder had only `src/` and a stray 101-byte `package-lock.json`; removed stray lockfile, created subfolders with PowerShell `New-Item`, saved Batch 1 files, and ran `npm install` cleanly (385 packages).
- **`npm audit` 4 moderate warnings (`glob` / `minimatch`):** Build-time only inside `vite-plugin-pwa` -> `workbox-build` (`devDependencies`); never shipped to the browser. **DO NOT run `npm audit fix --force`** (downgrading `vite-plugin-pwa` to `1.1.0` breaks Vite 8).

### Manual Code Fixes Applied (Do Not Revert)
1. **`src/index.css`:** Fixed malformed `- {` selector (Markdown bullet typo) to `* {` so Tailwind CSS v4 parses cleanly.
2. **`vite.config.js` (`modeCspPlugin`):** Changed `generateBundle(_outputOptions, bundle)` to `generateBundle: { order: "post", handler(_outputOptions, bundle) { ... } }` so SHA-256 script hashing runs *after* `vite-plugin-singlefile`'s post-order inlining hook.
3. **`vite.config.js` (`analysisWorkerVirtualPlugin`):** Removed unused `path`/`fileURLToPath` imports and changed worker import path from `path.resolve(...)` to root-relative `"/src/worker/analysisWorker.js"` to avoid Windows `C:/` URL-scheme errors in Vite 8 / Rolldown.
4. **`src/engine/astAnalyzer.js` (`window.postMessage` bug):** `normalizeApi()` strips `"window."` / `"self."` / `"globalThis."`, turning `window.postMessage()` into `"postMessage"`. Updated both `detectWrapperBody()` and Section D (`Window postMessage Bridge`) to match `api === "postMessage"` alongside `"window.postMessage"` and `".postMessage"`.

---

## 6. Current File Tree & Module Exports

### Root & Styles (Batch 1)
- `.gitignore` — Excludes `node_modules/`, `dist/`, `dist-offline/`, `.vite/`, `*.log`.
- `PROJECT_STATE.md` — Single source of truth for project state, contracts, and fixes.
- `package.json` — Dependencies and `dev` / `build:pwa` / `build:offline` / `preview` scripts.
- `vite.config.js` — `virtual:analysis-worker`, mode-isolated PWA/SingleFile plugins, post-order CSP injector.
- `index.html` — Dark root shell with inline SVG data-URI favicon (no static CSP tag; injected at build time).
- `src/index.css` — Tailwind v4 import, dark scrollbars, CodeMirror highlight/gutter classes.

### Pure Analysis Engine & Worker RPC (Batch 2)
- `src/engine/crxUnpacker.js`
  - `UNPACK_LIMITS` (`10 MB` header, `80 MB` total unzipped, `5 MB` single text, `10 MB` binary magic cap, `10,000` entries)
  - `sha256Hex(bufferOrBytes: ArrayBuffer | Uint8Array): Promise<string>`
  - `unpackCrx(arrayBuffer: ArrayBuffer): Promise<{ format, sha256, packageBytes, entries }>`
- `src/engine/manifestAuditor.js`
  - `normalizePath(rawPath: string): string`
  - `resolveRelativePath(baseHtmlPath: string, refPath: string): string`
  - `resolveLocaleMessage(rawValue: string, localeMessages: Map<string, string>): string`
  - `propagateHtmlScriptContexts(htmlPath: string, htmlContent: string, contexts: Set<string>, contextMap: Map): void`
  - `auditManifest(manifest: object, rawEntries: Array): { contextMap, findings, manifestSummary }`
- `src/engine/astAnalyzer.js`
  - `analyzeJavaScriptFile(filePath: string, code: string, primaryContext: string): { parseMode, sinks, endpoints, findings, dynamicContexts, urls }`
- `src/engine/flowLinker.js`
  - `linkCrossContextFlows(endpoints: Array): Array<FlowEdge>`
- `src/engine/xmlExporter.js`
  - `estimateTokens(text: string): number`
  - `estimateSelectedTokens(report: AnalysisReport, selectedPaths: Set<string> | Array<string>): { selectedCount, totalChars, approxTokens }`
  - `exportGeminiXml(report: AnalysisReport, options?: { selectedPaths?, maxUrls? }): string`
- `src/engine/runPipeline.js`
  - `runPipeline(arrayBuffer: ArrayBuffer, options?: { fileName?, onProgress?, yieldToMain? }): Promise<AnalysisReport>`
- `src/worker/analysisWorker.js`
  - Handles `PING` -> `PONG` and `ANALYZE` -> `PROGRESS` / `RESULT` / `ERROR` over `self.onmessage` / `self.postMessage`.
- `src/worker/workerClient.js`
  - `analyzePackage(arrayBuffer: ArrayBuffer, options?: { fileName?, onProgress? }): Promise<{ report: AnalysisReport, runtime: "worker" | "main-thread-fallback" }>`
  - `terminateAnalysisWorker(): void`

### Store & UI (Pending Batch 3)
- `src/store/useWorkbenchStore.js`, `src/main.jsx`, `src/App.jsx`, `src/components/TopBar.jsx`, `src/components/PackageExplorer.jsx`, `src/components/CodeViewer.jsx`, `src/components/TriagePanel.jsx`

---

## 7. Data Contracts (`AnalysisReport` — `schemaVersion: "0.1.0"`)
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

### Engine Edge-Case Rules Active in v0.1
- **ZIP-bomb double check:** Enforces byte ceilings on both declared `originalSize` and actual inflated `byteLength`; flags NUL bytes in misnamed text files and WASM magic header `00 61 73 6D`.
- **Wildcard flow cap:** Skips wildcard-only `storage` edges and caps `*` -> `*` flows at 8 per receiver across distinct contexts.
- **Dynamic context propagation:** Updates file contexts from `chrome.scripting.executeScript`, `chrome.tabs.executeScript`, and `chrome.offscreen.createDocument` (including HTML `<script src>` inside offscreen documents).
- **2 MB auto-AST cap:** JS files over 2 MB are marked `skipped-size` with a `LOW` finding to prevent worker stalls.

---

## 8. Milestone Roadmap
- **v0.1 (Active — 2/3 batches done):** End-to-end vertical slice verified in `dev`, `build:pwa`, and `build:offline` on `file://`.
- **v0.2:** `astNormalizer.js` (custom 50-line bottom-up transformer + `astring`, strict-only `<= 500 KB`), `vendorAndEntropy.js` + 3-tier size caps, MV3 `declarativeNetRequest` static JSON ruleset auditor, global cross-file search (regex/literal), canonical Normalized vs. Raw line orientation.
- **v0.3:** `eslint-scope` + `eslint-visitor-keys` (`ranges: true`, `ecmaVersion: 2024`, strict-only + fallback), multi-hop flow chain stitching (`CS_MAIN -> CS_ISOLATED -> SW`), Vitest security fixture suite (`tests/engine.test.js`).
- **v1.0:** CodeMirror gutter icons, minimap risk ticks, inline flow jump widgets, `ExportModal.jsx` with Gemini prompt prependers, full PWA offline verification, GitHub Actions CI/CD (Vitest + PWA deploy + offline `.html` release artifact).

---

## 9. Change Log
- **2026-12-05 — Architecture & Audit:** Pivoted from hand-coded `file://` prototype to Vite PWA + offline single-file dual build; resolved 7 audit traps (worker RPC, dual CSP, opaque SHA-256, AST fallbacks, tiered caps, DNR/binary/search essentials).
- **2026-12-05 — v0.1 Batch 1:** Created project structure and base files (`package.json`, `vite.config.js`, `index.html`, `src/index.css`); resolved PowerShell policy and `ENOENT` setup issues; fixed CSS universal selector and Vite post-order CSP hook; ran `npm install`; initialized Git and `PROJECT_STATE.md`.
- **2026-12-05 — v0.1 Batch 2:** Implemented 6 pure engine modules and 2 Web Worker RPC files (`crxUnpacker`, `manifestAuditor`, `astAnalyzer`, `flowLinker`, `xmlExporter`, `runPipeline`, `analysisWorker`, `workerClient`); fixed normalized `postMessage` detection in `astAnalyzer.js` and Windows root-relative worker import in `vite.config.js`.