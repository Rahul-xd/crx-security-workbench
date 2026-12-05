# CRX Security Workbench — Project State

## Current Status
- **Active Milestone:** v0.1 (Working End-to-End Prototype)
- **Completed:** Batch 1 (Folder scaffold, `package.json`, dual-mode `vite.config.js`, `index.html`, `src/index.css`, `npm install`, local fixes, Git & state-tracking setup)
- **Next Up:** Batch 2 (`src/engine/*` + `src/worker/*`)
- **Remaining in v0.1:** Batch 2 (Engine + Worker), Batch 3 (Store + UI + `src/main.jsx` + `dev` & `file://` verification)

## Environment & Locked Stack
- **Machine / Shell:** Windows PowerShell (`C:\Users\potta.rahul\Desktop\crx-security-workbench`)
- **Runtime:** Node `v26.14.0`, npm `11.21.3`
- **Primary Target:** HTTPS Static PWA (`github.io` / `pages.dev`) via `npm run build:pwa`
- **Backup Target:** Air-gapped single-file HTML (`file://`) via `npm run build:offline`
- **Core Dependencies (Installed & Verified):**
  - `react` ^19.3.1, `react-dom` ^19.3.1, `zustand` ^5.1.0, `lucide-react` ^1.88.0
  - CodeMirror 6 (`codemirror`, `@codemirror/view`, `@codemirror/state`, `@codemirror/commands`, `@codemirror/language`, `@codemirror/search`, `@codemirror/theme-one-dark`, lang packages for JS/JSON/HTML/CSS)
  - Analysis: `fflate` ^0.8.2, `acorn` ^8.15.0, `acorn-walk` ^8.3.4, `acorn-loose` ^8.4.0
- **Dev Dependencies:** `vite` ^8.4.0, `@vitejs/plugin-react` ^6.3.0, `tailwindcss` ^4.3.5, `@tailwindcss/vite` ^4.3.5, `vite-plugin-pwa` ^2.0.0, `vite-plugin-singlefile` ^2.3.4
- **Audit Note:** 4 moderate `npm audit` warnings come solely from build-time `glob`/`minimatch` inside `vite-plugin-pwa`. Safe to ignore; **never** run `npm audit fix --force` (downgrading `vite-plugin-pwa` breaks Vite 8).

## Locked Architecture Rules
1. **100% Client-Side / Zero Exfiltration:** All `.crx`/`.zip` unpacking, AST parsing, and XML bundling run locally in browser RAM.
2. **Mode-Isolated Dual Builds (`vite.config.js`):**
   - `pwa` mode (`--mode pwa`): loads `VitePWA` (`injectRegister: "script"`), `worker.format: "es"`, outputs `dist/`, injects CSP with `script-src 'self'` and `connect-src 'self'`.
   - `offline` mode (`--mode offline`): loads `viteSingleFile`, `worker.format: "iife"`, outputs `dist-offline/`, strips manifest link, injects CSP with auto-computed `script-src 'sha256-...'` and `connect-src 'none'`.
3. **Worker Virtual Module (`virtual:analysis-worker`):** Resolves to `src/worker/analysisWorker.js?worker` in dev/pwa and `?worker&inline` in offline builds. No `comlink` or `vite-plugin-comlink` — use lightweight native Promise RPC in `workerClient.js` with a 1.5s handshake timeout and automatic main-thread chunked fallback if `file://` blocks Blob workers.
4. **Offline Hashing:** Use `crypto.subtle.digest("SHA-256")` when available, with a zero-dependency pure-JS SHA-256 fallback for opaque `file://` contexts.
5. **Offline CSP Script-Hashing Safety:** Never embed raw literal closing `</script>` strings inside JS code/regexes (split them like `"</scr" + "ipt>"`) so `modeCspPlugin`'s script regex never terminates early during `build:offline`.
6. **AST Guardrails (v0.1 → v0.3):** Never pass `acorn-loose` ASTs into `astring` or `eslint-scope`; keep `src/engine/` 100% UI/DOM-free.

## Current File Tree
- `.gitignore` — Ignores `node_modules/`, `dist/`, `dist-offline/`, `.vite/`, `*.log`.
- `PROJECT_STATE.md` — Single source of truth for architecture, contracts, fixes, and changelog.
- `package.json` — Scripts (`dev`, `build:pwa`, `build:offline`, `preview`) and locked dependencies.
- `vite.config.js` — `virtual:analysis-worker`, mode-isolated PWA/SingleFile plugins, post-order CSP injector.
- `index.html` — Dark shell with inline SVG data-URI favicon (CSP injected at build time).
- `src/index.css` — Tailwind CSS v4 import, dark scrollbars, CodeMirror sink/critical/jump/gutter highlight classes.
- `src/engine/`, `src/worker/`, `src/store/`, `src/components/` — Created and ready for Batches 2 & 3.

## Manual Fixes Applied
1. `src/index.css`: Fixed malformed `- {` selector to `* {`.
2. `vite.config.js`: Changed `modeCspPlugin`'s `generateBundle` to `generateBundle: { order: "post", handler(...) }` so SHA-256 hashing runs *after* `vite-plugin-singlefile` inlines the JS bundle.

## Data Contracts & Module Exports
*(To be filled from Batch 2 & Batch 3 deltas)*
- `AnalysisReport`: Pending Batch 2
- `src/engine/*`: Pending Batch 2
- `src/worker/workerClient.js`: Pending Batch 2
- `src/store/useWorkbenchStore.js`: Pending Batch 3

## Milestone Roadmap
- **v0.1 (Active):** Working vertical slice — unpacker + pure-JS SHA-256 + binary/WASM inventory, manifest auditor + `__MSG_*__`, basic Acorn sink/bridge analyzer, 1-hop flows, Gemini XML export, 3-pane CM6 UI, verified in `dev` and `build:offline` on `file://`.
- **v0.2:** `astNormalizer.js` (custom bottom-up transformer + `astring`), vendor/entropy triage, 3-tier size caps, MV3 DNR static ruleset auditor, global cross-file search, IOCs tab, canonical line orientation.
- **v0.3:** `eslint-scope` + `eslint-visitor-keys`, multi-hop chains, dynamic `executeScript` propagation, Vitest security fixture suite.
- **v1.0:** CM6 severity gutter icons/minimap/inline flow badges, Export Modal prompt presets, full PWA offline verification, GitHub Actions CI/CD.

## Change Log
- **2026-12-05 — v0.1 Batch 1:** Created project structure and Batch 1 files (`package.json`, `vite.config.js`, `index.html`, `src/index.css`), applied CSS and Vite post-order CSP hook fixes, ran `npm install` cleanly, initialized Git and `PROJECT_STATE.md`.


## Batch 2 — Core Engine & Worker RPC Modules

### New Files & Exported Signatures
- `src/engine/crxUnpacker.js`
  - `UNPACK_LIMITS` (constant object: 10 MB header, 80 MB total unzipped, 5 MB single text, 10 MB binary magic cap, 10,000 entries)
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

### AnalysisReport JSON Data Contract (schemaVersion `"0.1.0"`)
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

### Edge-Case Rules Added in Batch 2
- **Handshake-before-transfer:** `workerClient.js` completes a 1.5s `PING`/`PONG` handshake before transferring `ArrayBuffer` zero-copy so the buffer is never detached if `file://` blocks Blob workers.
- **ZIP-bomb double verification:** Checks both declared `originalSize` in `fflate`'s filter and actual inflated `data.byteLength`, plus detects NUL bytes in misnamed text extensions and WASM magic header `00 61 73 6D`.
- **Wildcard flow cap:** Prevents cartesian flow explosions by skipping wildcard-only `storage` links and capping `*` -> `*` edges to 8 per receiver across distinct contexts.
- **Dynamic context propagation:** Propagates `chrome.scripting.executeScript`, `chrome.tabs.executeScript`, and `chrome.offscreen.createDocument` (including HTML script propagation for offscreen docs).
- **2 MB auto-AST ceiling:** JS files > 2 MB are marked `skipped-size` with a `LOW` finding to prevent worker stalls in v0.1.
- **Offline CSP script-tag safety:** Zero literal closing script tags appear anywhere in Batch 2 JS strings, regexes, or comments.

### Change Log
- **Batch 2 (v0.1 Engine & Worker):** Implemented hardened CRX/ZIP unpacker with pure-JS SHA-256 fallback, manifest/locale auditor, Acorn AST analyzer, 1-hop cross-context flow linker, Gemini XML exporter, pipeline runner, and handshake-guarded Web Worker RPC client with main-thread fallback.