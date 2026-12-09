# Charlotte (CRX Security Workbench) — Architecture & Developer Handbook (`v0.4.0`)

This document explains how **Charlotte** works from scratch—its layer boundaries, end-to-end data flows, interactive workflows, engineering trade-offs, reading order, and exact file locations for making future changes.

---

## 1. The 4-Layer Mental Model

Charlotte is intentionally split into **four isolated layers** so you never have to hold the entire codebase in your head at once:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ 4. UI / Screen Layer (`src/components/`, `src/App.jsx`, `src/main.jsx`) │
│    Thin React 19 panels + CodeMirror 6 + Tailwind v4 semantic tokens    │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ reads atomic selectors / dispatches actions
┌───────────────────────────────▼─────────────────────────────────────────┐
│ 3. Bridge Layer (`src/store/useWorkbenchStore.js` + `src/worker/`)      │
│    Zustand v5 store + Web Worker RPC (with `file://` main-thread fallback)│
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ sends ArrayBuffers / RPC messages
┌───────────────────────────────▼─────────────────────────────────────────┐
│ 2. Pure Engine Layer (`src/engine/`)                                    │
│    100% pure JS — ZERO React, ZERO DOM. Produces `AnalysisReport` JSON  │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
┌───────────────────────────────▼─────────────────────────────────────────┐
│ 1. Shared Utilities (`src/utils/`)                                      │
│    `safeStorage.js` (safe `localStorage`) + `contextMeta.js` (tooltips) │
└─────────────────────────────────────────────────────────────────────────┘
```

**Why this separation matters:**
- You can test the entire security engine in plain Node.js (`npm test` via Vitest) without a browser or DOM.
- Heavy work (unzipping 250 MB+ `.crx` files, Acorn AST parsing, global regex search, `eslint-scope` indexing) runs off the main thread in a Web Worker so the UI stays at 60 FPS.
- Swapping or redesigning UI components never risks breaking unpacking, AST analysis, or XML export logic.

---

## 2. End-to-End Trace: Dropping a `.crx`, `.zip`, or Unpacked Folder

Follow this exact chain from the moment you drop an extension onto the page until code and findings appear on screen:

### Stage 1 — Ingestion (`src/App.jsx`)
1. **Archive drop / picker (`.crx` or `.zip`):** `App.jsx` passes the `File` object to `analyzeFile(file)` in `useWorkbenchStore.js`, which reads `file.arrayBuffer()`.
2. **Unpacked folder drop / picker (`webkitdirectory` / `webkitGetAsEntry`):**
   - Recursively walks folders using a full `readEntries()` loop (bypassing Chromium's 100-entry-per-call cap) and skips `.git/` and `node_modules/`.
   - **Manifest-first DNR peek:** Reads `manifest.json` first via `extractDnrPathsFromManifestText()` so extensionless MV3 `declarativeNetRequest` rulesets (often UUID filenames) are read as text up to `5 MB`.
   - **Selective binary reading:** Reads full `ArrayBuffer`s for `<= 4 MB` `.wasm` modules (for static section parsing), `<= 256 KB` raster images within a `15 MB` cumulative budget (for lazy previews), `<= 256 KB` non-raster binaries (for SHA-256), and `<= 256 KB` extensionless files (for NUL-byte sniffing). Oversized binaries—or files hitting the `300 MB` RAM ceiling—degrade cleanly to 16-byte header slices.
   - Hands the descriptors to `analyzeFolderFiles(descriptors, folderName)`.

### Stage 2 — Worker Handshake & Zero-Copy Transfer (`src/worker/workerClient.js` → `analysisWorker.js`)
1. `vite.config.js` exposes a virtual module `virtual:analysis-worker` that resolves to `?worker` in dev/PWA and `?worker&inline` (an inline Blob worker) in the single-file offline HTML build.
2. Before trusting the worker, `workerClient.js` runs a **1.5-second `PING`/`PONG` handshake**.
   - **If `PONG` arrives:** Transfers the `ArrayBuffer` zero-copy (`[arrayBuffer]`) via `ANALYZE` or `ANALYZE_FOLDER`.
   - **If blocked (some strict `file://` Chromebook profiles):** Automatically falls back to running `runPipeline()` on the main thread with `yieldToMain: true` (yielding periodically so the browser stays responsive). Both modes maintain identical stateful caches.

### Stage 3 — The Pure Analysis Pipeline (`src/engine/runPipeline.js`)
Inside the worker (or fallback), `runPipeline()` orchestrates every engine module in strict order:

1. **Archive Unpacking, Extension ID & WASM Parsing (`crxUnpacker.js` + `wasmParser.js`):**
   - Computes package SHA-256 via `crypto.subtle.digest` with an **in-place pure-JS SHA-256 fallback** (128-byte tail buffer) for opaque `file://` origins where Web Crypto is disabled.
   - Strips CRX3/CRX2 headers to locate the ZIP payload (`PK\x03\x04`) and derives the **32-char Chrome Extension ID (`a–p`)**:
     - **CRX3:** Bounds-checked Protobuf wire reader extracts `CrxFileHeader` field `10000` (`signed_header_data`) → `SignedData` field `1` (`crx_id`, 16 raw bytes), falling back to SHA-256 of RSA/ECDSA `public_key` (fields `2`/`3`).
     - **CRX2:** Hashes the DER public key right after the 16-byte header.
   - Runs a `<1 ms` manifest-first DNR peek, then selectively inflates archive entries via `fflate ^0.8.3`'s `filter()` callback enforcing security caps: `1 GB` declared archive ceiling, `300 MB` inflated RAM cap, `>200x` ZIP-bomb ratio cap above `512 KB`, `5 MB` single-text cap, `256 KB` binary cap, and `..`/`\0`/`__proto__`/`prototype`/`constructor` path rejection.
   - **Temporary `<= 4 MB` `.wasm` inflation:** Inflates `.wasm` modules temporarily, runs `parseWasmBinary()` (pure-JS LEB128/UTF-8 reader extracting Section 2 Host Imports & Section 7 Exports without ever calling `WebAssembly.compile`), precomputes binary `sha256`, and **immediately deletes the raw WASM bytes** from RAM.
   - **Worker-only raster cache:** Stores `<= 256 KB` raster images (`.png`, `.jpg`, `.gif`, `.webp`, `.ico` — **strictly excluding `.svg`**) up to `15 MB` cumulative inside an out-of-band `binaryPreviewMap` passed via `onBinaryPreviewMap` callback. Raw `Uint8Array` buffers are **never** attached to `AnalysisReport.files[]`, keeping the report 100% `structuredClone`-safe.
   - Strips UTF-8 BOMs and redundant single wrapper folders (remapping `binaryPreviewMap` keys to match).

2. **Manifest, Execution Contexts & DNR Auditing (`manifestAuditor.js`):**
   - Parses `manifest.json` (tolerating JSONC comments/trailing commas or degrading to `{}`), pretty-prints it so findings map to exact lines, resolves `_locales/__MSG_*__` names, and falls back to `deriveExtensionIdFromBase64Key(manifest.key)` when unpacking a `.zip` or folder.
   - Tags every file with its Chrome execution contexts ordered by strict privilege precedence:
     `SW > OFFSCREEN > UI > CS_ISOLATED > CS_MAIN > SANDBOX > WAR > UNKNOWN`
   - Walks HTML `<script src>` references (tagging unreferenced custom HTML pages as `UI`), traces bounded Vite/CRXJS thin-loader wrappers (`<= 2 KB` / `<= 20` lines, max depth `2`), records `manifestDeclaredPaths` for entrypoint promotion, flags risky permissions/CSPs/overrides, and runs `auditDnrRulesets()` (auto-formatting rulesets `<= 512 KB` / `<= 2,000` rules to flag CSP/security-header stripping, auth header tampering, and redirects).

3. **Noise Classification, Entropy & Trojan Vendor Checks (`vendorAndEntropy.js`):**
   - Identifies vendor libraries (including Vite/Rollup-hashed `pdf.worker`, `lottie`, `monaco`, `tesseract`), locales (`_locales/`, `localization/`, `i18n/`, etc.), lockfiles, metadata, and user `ignoreGlobs`.
   - Computes Shannon entropy (`> 5.7` on custom JS) and obfuscation signatures (`_0x...`, hex/unicode runs, `fromCharCode`, `eval+atob`).
   - Scans skipped vendor/locale JS for **Trojan APIs** (privileged `chrome.*` / `eval` calls hiding inside a supposed library), suppressing the alert if the file was promoted as a manifest-declared entrypoint.
   - Routes every file into one of **5 Priority Groups**: `manifest_dnr` → `core_scripts` (including promoted `vendor/` entrypoints) → `pages_styles` → `vendor` → `noise_assets` (including `.svg`, which is scanned for `SVG_ACTIVE_CONTENT`).

4. **4-Tier JS Normalization (`astNormalizer.js`):**
   Before AST analysis runs, custom JS is normalized so CodeMirror line numbers match AST finding lines 1:1. The untouched source stays in `file.rawContent`; canonical normalized text lives in `file.content`.
   - **Tier 1A (`<= 350 KB`, `1.5 MB` cumulative cap):** Strict `acorn` parse → bottom-up static deobfuscation (escapes, string concats, safe `atob`/`fromCharCode`, bracket-property unwrapping) → `astring` codegen (applied only if minified or transforms fired, preserving comments on clean files).
   - **Tier 1B (`350 KB–1.2 MB`):** Fast O(N) lexer formatter (`lightFormatJs`) on minified files.
   - **Tier 2 (`1.2–2.5 MB`, or up to `4 MB` for `SW` / manifest entrypoints):** Scanned raw with an on-demand **Format** button.
   - **Tier 3 (`> 2.5 MB` / `> 4 MB` SW, or non-entrypoint vendor/locale/meta):** Auto-AST skipped for speed, with an on-demand **Force AST** button.

5. **AST Security & Cross-Context Extraction (`astAnalyzer.js` + `HIDDEN_UNICODE_BIDI`):**
   - Extracts external URLs from CSS files into `cssUrls`.
   - Parses canonical JS with strict `acorn` (falling back to `acorn-loose`, then regex) and normalizes bundler/`webextension-polyfill` wrappers (`K.default.*`, `r.Z.*`, `o.ZP.*`, `e.<ns>.*`) using `Map`-backed namespace allowlists (preventing `Object.prototype` collisions).
   - Extracts **sinks** (`RHC/EVAL`, `CHROME_API`, `NETWORK`, `DOM`, `BRIDGE`), **cross-context bridge endpoints** (recording receiver `handlerStartLine`/`handlerEndLine` and filtering `port`/`worker.postMessage` noise), **string & `TemplateLiteral` URLs** (splitting adjacent protocol boundaries), and dynamic `executeScript`/`offscreen` context propagations.
   - Runs `HIDDEN_UNICODE_BIDI` (`HIGH`) across custom text files + `manifest.json` (with `rawContent` fallback so `astring`-stripped comments can't hide Trojan-Source bidi overrides `U+202A–U+202E` / `U+2066–U+2069` or zero-width chars).

6. **Permission Usage & Multi-Hop Flow Linking (`permissionApiMap.js` + `flowLinker.js`):**
   - Counts core-JS + static-DNR usage for every declared manifest permission (`metadata.permissionUsage`) using two-tier polyfill-aware regexes.
   - Links sender/receiver bridge endpoints into cross-context flows:
     1. **Pre-dedupe 2-hop stitching (`stitchMultiHopFlows`):** Finds escalating trust-boundary relays (`CS_MAIN/WAR -> CS_ISOLATED -> SW`, `SANDBOX -> UI/CS_ISOLATED -> SW`) verified by handler line containment (top 25 chains).
     2. **Noise reduction:** Suppresses intra-context/same-file `storage` flows, deduplicates repetitive `INFO`/storage edges into `occurrences`, and caps wildcard `INFO` edges globally at `60` (`stats.omittedWildcardFlows`).

### Stage 4 — Worker Cache, Store Hydration & Screen Render
1. `analysisWorker.js` saves `packageCache = createPackageCacheFromReport(report, binaryPreviewMap)` in worker RAM and sends the JSON `AnalysisReport` back to `useWorkbenchStore.js`.
2. `useWorkbenchStore.js` computes the default **Core Custom** selection, hydrates any saved `sha256`-keyed **Review Bookmarks** (`crx_wb_review_notes`), computes `tokenStats` (including `<analyst_notes>` overhead), opens `manifest.json` in `openTabs`, and triggers the React UI render.

---

## 3. How Every Interactive Workflow Works (Zero Re-Unpack)

Once a package is open, Charlotte never re-unpacks the archive. Every live analyst action operates on the stateful `packageCache` or in-memory report:

| Workflow | Files Involved | How It Works Under the Hood |
| :--- | :--- | :--- |
| **Deep Deobf / Format / Force AST** | `CodeViewer` → `useWorkbenchStore` → `workerClient` → `analysisWorker` → `runPipeline` | Sends `NORMALIZE_FILE` or `FORCE_SCAN_FILE`, evicts the file from the worker's 3-file symbol LRU cache, mutates only that file in `packageCache`, re-links flows/chains/permissions, and merges a compact `FILE_UPDATED` delta into Zustand. |
| **Symbol Nav (`Ctrl+Click`) & `⇄` Flow Gutter + 3-Line Previews** | `CodeViewer` → `useWorkbenchStore` → `symbolIndexer.js` (`INDEX_SYMBOLS`) | Canonical JS `<= 1.2 MB` is lazily indexed via strict `acorn` + `eslint-scope` into a flat `{ ok, defs, refs }` array cached in a **3-file Worker LRU** and searched in O(log N) via `findSymbolAtOffset()`. `Ctrl+Click` uses token-first disambiguation (bridge callee/key → flow jump; wrapper → 2-section popover; local symbol → Go-to-Def / References). Flow popovers pull 3-line target code snippets (`[L-1, L, L+1]`, clamped to 90 chars) straight from in-memory `report.files` with zero extra RPC. |
| **Lazy Raster Preview & Per-File SHA-256** | `BinaryForensicCard` / `CodeViewer` → `useWorkbenchStore` → `analysisWorker` | `GET_BINARY_PREVIEW` copies a fresh non-detaching `.slice().buffer` from `packageCache.binaryPreviewMap`; `BinaryForensicCard` creates a `Blob` URL inside a race-proof `useEffect` (`cancelled` guard) and revokes it on cleanup. `HASH_FILE` computes text SHA-256 lazily and caches it in Zustand's dedicated `fileHashesByPath: {}` map (never cloning `report.files[idx]`, so CodeMirror never reloads). |
| **Command Palette (`Ctrl+P` / `Ctrl+K` / `Ctrl+Shift+O`)** | `App.jsx` → `CommandPalette.jsx` → `useWorkbenchStore` | Mounted at `App.jsx` root (so it works inside `Alt+Z` Focus Mode). Overrides Chrome's Print/Omnibox/Bookmark shortcuts before input guards. Fuzzy File Finder scores and caps at top **50** matches (boosting `manifest.json`, `core_scripts`, open tabs, basenames). Typing `@` (or `Ctrl+Shift+O`) switches seamlessly to Symbol Outline (reusing the Worker's `INDEX_SYMBOLS` 3-file LRU, capped at **80** symbols, guarded on non-JS/binary/Raw/loose/`>1.2 MB`). |
| **Global Search & Permission Audit (`Ctrl+Shift+F`)** | `TriagePanel` → `useWorkbenchStore` → `globalSearch.js` (`SEARCH_FILES`) | Scans every file in scope inside the worker (`200+` per-file match count cap, `18` previews/file, `1,000` stored previews total). Clicking any Manifest Permission pill runs the exact same case-sensitive regex used by `permissionApiMap.js` for 1:1 count parity and auto-expands Triage if collapsed. |
| **Reactive URL Triage & Lists** | `TriagePanel` → `urlClassifier.js` + `useWorkbenchStore` | Classifies `urls` + `cssUrls` reactively in `useMemo` with strict precedence: **Watchlist (`threat`) > Whitelist (`safe`) > Built-in rules**. Supports dotless Watchlist substring rules and JSON import/export (`charlotte-url-lists.json`). |
| **Review Bookmarks & Notes (`m`)** | `CodeViewer` + `TriagePanel` → `useWorkbenchStore` → `safeStorage.js` → `xmlExporter.js` | Anchored strictly to canonical lines (blocked with a toast in Raw view). Persisted under `crx_wb_review_notes` as a **40-package monotonic LRU** (`100` notes/pkg, `1,000` chars/note, `90`-char line snippet). Viewable in TriagePanel's `Notes (N)` drawer, plotted as purple ticks on the Risk Rail, and exported inside `<analyst_notes>` when enabled in `ExportModal`. |
| **Zero-Flash Light/Dark Theme** | `src/main.jsx` + `src/index.css` + `CodeViewer.jsx` | `main.jsx` reads `crx_wb_theme` synchronously before `createRoot().render()` and sets `document.documentElement.dataset.theme` (no inline `<script>` in `index.html`, keeping PWA `script-src 'self'` clean). Tailwind v4 `@theme inline` maps `--wb-*` CSS variables to utilities; CodeMirror swaps `oneDark` vs. `charlotteLightExtension` live via `themeCompartment` with zero editor remount. |
| **Editor Performance & Ergonomics** | `CodeViewer.jsx` + `StatusBar.jsx` + `App.jsx` | `Spaces: 2/4` uses a viewport-only CodeMirror `ViewPlugin` (`padding-right` on leading spaces) so AST & `Ctrl+Click` offsets never drift. `largeFileCompartment` disables `foldGutter()` and `highlightSelectionMatches({ maxMatches: 200 })` on `> 1.2 MB` / `ultraLongLine` files. `highlightSpecialChars()` stays always-on (pure-DOM `[U+XXXX]` pills). The 130-bucket Risk-Tick Rail sits as a flex sibling outside `.cm-scroller`. Cursor `Ln/Col` emits via `80 ms` throttled `window` CustomEvent (`charlotte:cursor-pos`) directly to `StatusBar` local state so arrow keys never re-render React. |
| **Chunked Gemini XML Export** | `ExportModal.jsx` → `xmlExporter.js` | Built lazily only when ExportModal opens. Strips allowlisted media Base64 (`image/*`, `font/*`, `audio/*`, `video/*` `>= 200` chars — never JS/HTML), omits XML-namespace boilerplate URLs, includes `<multi_hop_chains>` and `<analyst_notes>`, splits by token budget (`60K`/`120K`/`200K`/Single), and packages multi-part `.zip` via `fflate.zipSync`. |

---

## 4. Key Engineering Decisions & Trade-Offs (Interview Talking Points)

If someone asks *"Why did you build X this way?"*, here are the exact reasons behind Charlotte's toughest architectural choices:

1. **Dual-Mode Single Codebase (PWA + Air-Gapped Single-File HTML):**
   - Security analysts often review suspicious `.crx` files on locked-down corporate Chromebooks or offline machines where external networks are blocked. A single Vite codebase builds both an HTTPS GitHub Pages PWA (`build:pwa`) and a self-contained single-file HTML (`build:offline` via `vite-plugin-singlefile`) with `connect-src 'none'` and post-bundle SHA-256 CSP script hashing (`generateBundle: { order: "post" }`).
2. **Native Promise Worker RPC (No Comlink) + Automatic `file://` Fallback:**
   - Avoids proxy overhead and handles Chromium environments that block Blob Workers on `file://` via a deterministic 1.5s `PING`/`PONG` probe before transferring buffers.
3. **Pure-JS SHA-256 & Pure-JS WASM Binary Parser:**
   - `crypto.subtle` is undefined on opaque `file://` origins, so Charlotte falls back to an in-place pure-JS SHA-256 implementation (allocating only a 128-byte scratch tail buffer so 250 MB+ files don't double RAM).
   - Calling `WebAssembly.compile()` on untrusted extension binaries is a security surface; `wasmParser.js` reads LEB128 section headers directly from raw bytes and discards the inflated buffer immediately after extracting imports/exports.
4. **Strict-Only AST Transforms (`acorn` vs. `acorn-loose`):**
   - `acorn-loose` recovers syntax errors by inserting placeholder/empty nodes. Passing a loose AST into `astring` or `eslint-scope` produces corrupted code or crashes. Charlotte strictly gates `astring` deobfuscation and `eslint-scope` symbol indexing to strict Acorn parses, using `acorn-loose` only for read-only sink/URL/bridge extraction.
5. **Preventing CodeMirror Remounts & React Re-Render Storms:**
   - CodeMirror 6 state updates (theme, wrap, visual 4-space indent, font size, flow gutter, large-file guard) use `Compartment.reconfigure()` instead of recreating `EditorState`.
   - Lazy per-file SHA-256 hashes live in `fileHashesByPath` rather than mutating `report.files[idx]` (which would invalidate `loadedDocRef` and wipe scroll/cursor/folds).
   - High-frequency UI signals (`Ln/Col` cursor moves at 80 ms, splitter dragging at 60 FPS) bypass Zustand via CustomEvents / local component state and commit only when settled.
6. **Zero New Dependencies in `v0.4.0`:**
   - Replacing `@replit/codemirror-minimap` with a 130-bucket flexbox Risk-Tick Rail, writing a ~50-line CRX3 Protobuf wire reader, and writing a pure-JS WASM parser kept `charlotte-offline.html` fast, auditable, and zero-exfiltration.
7. **Deferring 2-Pane Split View to `v0.5.0`:**
   - On 1366×768 laptops, splitting a 750px center pane yields ~45 chars/editor unless sidebars collapse. Shipping 15 tabs + `Alt+Z` Focus Mode + 3-line target code previews inside flow popovers covers 95% of multi-hop workflows cleanly, while `v0.5.0`'s `@codemirror/merge` Diff Mode naturally introduces the shared dual-editor layout.

---

## 5. Recommended Reading Order (Easiest → Deepest)

If you want to read the actual source code over a few sessions and master every line, go in this exact order:

1. **Boot, Styling & Shell:** `index.html` → `src/main.jsx` → `src/index.css` → `src/utils/safeStorage.js` → `src/utils/contextMeta.js` → `src/App.jsx`
2. **State Management:** `src/store/useWorkbenchStore.js` (read the state shape first, then the actions grouped by feature: analysis, selection, tabs/focus, jump history, bookmarks, search, URL lists)
3. **Engine Orchestrator:** `src/engine/runPipeline.js` (this is the master table of contents for the entire analysis pipeline)
4. **Self-Contained Engine Modules:**
   - `src/engine/wasmParser.js` & `src/engine/crxUnpacker.js` (binary parsing, CRX3 Protobuf, `fflate` selective unzip)
   - `src/engine/manifestAuditor.js` & `src/engine/vendorAndEntropy.js` (contexts, DNR, entropy, priority groups)
   - `src/engine/urlClassifier.js`, `src/engine/permissionApiMap.js`, `src/engine/globalSearch.js`
   - `src/engine/flowLinker.js`, `src/engine/symbolIndexer.js`, `src/engine/xmlExporter.js`
5. **Deepest Engine Logic:** `src/engine/astNormalizer.js` → `src/engine/astAnalyzer.js`
6. **Executable Spec (Tests):** `tests/engine.test.js` & `tests/store.test.js` (reading the 35 test cases is the fastest way to see concrete inputs/outputs for every edge case)
7. **Threading & Build Pipeline:** `src/worker/analysisWorker.js` → `src/worker/workerClient.js` → `vite.config.js`
8. **UI Components (Simplest → Richest):** `ShortcutsModal.jsx` → `StatusBar.jsx` → `TopBar.jsx` → `BinaryForensicCard.jsx` → `ExportModal.jsx` → `CommandPalette.jsx` → `PackageExplorer.jsx` → `TriagePanel.jsx` → `CodeViewer.jsx`

---

## 6. "Where to Tweak What" Developer Cheat Sheet

Use this quick map whenever you want to modify or extend Charlotte yourself:

| What You Want to Change | Exact File(s) to Edit | What to Look For |
| :--- | :--- | :--- |
| **Add a new static security finding or sink** | `src/engine/astAnalyzer.js` (JS AST) or `src/engine/runPipeline.js` (file-level) | `CHROME_NAMESPACE_METHODS`, `SINK_*` detectors, `BASE_FINDING_RULES` |
| **Add a new manifest permission or API regex** | `src/engine/permissionApiMap.js` | `PERMISSION_RULES` / `getPermissionRule()` |
| **Adjust archive / RAM / AST size limits** | `src/engine/crxUnpacker.js`, `src/engine/runPipeline.js`, `src/engine/wasmParser.js` | `UNPACK_LIMITS`, `FORMAT_TIER_LIMITS`, `WASM_PARSE_LIMITS` |
| **Change vendor/locale/noise classification** | `src/engine/vendorAndEntropy.js` | `HASHED_VENDOR_FILE_RE`, `DEFAULT_IGNORE_GLOBS`, `assignPriorityGroup()` |
| **Tune built-in URL threat/safe heuristics** | `src/engine/urlClassifier.js` | `XML_NAMESPACE_HOSTS`, `classifyUrl()` |
| **Modify Gemini XML format or prompt presets** | `src/engine/xmlExporter.js` | `GEMINI_PROMPT_PRESETS`, `buildPreambleXml()`, `exportChunkedGeminiXml()` |
| **Change Dark/Light colors, badges, or gutters** | `src/index.css` | `:root`, `:root[data-theme="light"]`, `@theme inline`, `.wb-badge-*`, `.cm-*` |
| **Add or change a keyboard shortcut** | `src/App.jsx` + `src/components/ShortcutsModal.jsx` (+ `ExportModal.jsx` if modal-blocked) | Global `onKeyDown` listener, `SHORTCUT_GROUPS`, `BLOCKED_BACKGROUND_KEYS` |
| **Tweak Command Palette ranking or limits** | `src/components/CommandPalette.jsx` | `scoreFileEntry()`, `MAX_FILE_RESULTS`, `MAX_SYMBOL_RESULTS` |
| **Change CodeMirror extensions or Risk Rail** | `src/components/CodeViewer.jsx` | `createReadOnlyState()`, `largeFileCompartment`, `riskTicks`, `RISK_RAIL_BUCKETS` |
| **Change CSP headers or PWA/Offline build rules** | `vite.config.js` | `modeCspPlugin`, `analysisWorkerVirtualPlugin` |
| **Add a regression test for your tweak** | `tests/engine.test.js` or `tests/store.test.js` | Run `npm test` (or `npm run test:watch` while iterating) |