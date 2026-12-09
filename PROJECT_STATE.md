# Charlotte (CRX Security Workbench) — Project State (v0.4.0 Complete)

## 1. Current Status & Verification
- **Latest Production Release:** **`v0.4.0`** (merging `v0.4-changes` → `main` & tagging `v0.4.0`; prior tags: `v0.1.0`, `v0.2.0`, `v0.3.0`).
- **Repo & Distribution:** `https://github.com/Rahul-xd/crx-security-workbench` (Public, Template enabled)
  - **Live PWA:** `https://rahul-xd.github.io/crx-security-workbench/`
  - **Air-Gapped Offline Release:** Rolling `offline-latest` GitHub Release (`charlotte-offline.html`)
- **Schema & Verification (`v0.4.0`, zero new npm deps over `v0.3.0`):**
  - `npm test` — Vitest regression suite passing (`tests/engine.test.js` 32 fixtures + `tests/store.test.js` 3 fixtures if kept)
  - `npm run dev` — Local Vite dev server verified (Dark & Light modes)
  - `npm run build:pwa` + `npm run preview` — Zero warnings/errors
  - `npm run build:offline` — Zero warnings/errors; verified over `file://` (0 CSP errors, green `Worker` badge, Dark & Light modes)
- **Next Milestone (`v0.5.0` — Planned):**
  - **Canonical Extension Update Diff Mode (`prev.crx` vs. `next.crx`):** Shared `300 MB` inflated RAM budget, Triage Delta Summary (added/removed/modified files, new permissions, domains, sinks, multi-hop chains), and read-only `@codemirror/merge` diffing canonical `file.content`.
  - **Optional 2-Pane Split View:** Sharing the dual-editor container introduced for Diff Mode.
- **Full History & Manual Fixes Log (`#1–#37`):** See `CHANGELOG.md`.

---

## 2. Environment, CI & Locked Stack
- **Dev Machine:** Windows PowerShell — `C:\Users\potta.rahul\Desktop\crx-security-workbench`
- **Runtime:** Node `v26.14.0`, npm `11.21.3` (Vite 8 requires Node >= 20.19.0)
- **CI Gate (`.github/workflows/deploy.yml`):** `npm ci` → `npm test` → `build:pwa` (GitHub Pages) + `build:offline` (`charlotte-offline.html` uploaded to `offline-latest` Release) on pushes to `main`.
- **Production Dependencies (`package.json`):**
  - UI & State: `react` ^19.3.1, `react-dom` ^19.3.1, `zustand` ^5.1.0, `lucide-react` ^1.88.0
  - Editor: `codemirror` ^6.0.2, `@codemirror/view` ^6.44.0, `@codemirror/state` ^6.7.6, `@codemirror/commands` ^6.11.2, `@codemirror/language` ^6.13.1, `@codemirror/search` ^6.7.3, `@codemirror/theme-one-dark` ^6.1.3, `@codemirror/lang-javascript` ^6.2.5, `@codemirror/lang-json` ^6.0.2, `@codemirror/lang-html` ^6.4.12, `@codemirror/lang-css` ^6.3.1
  - Engine: `fflate` ^0.8.3, `acorn` ^8.15.0, `acorn-walk` ^8.3.4, `acorn-loose` ^8.4.0, `astring`, `eslint-scope`, `eslint-visitor-keys`
- **Dev Dependencies:** `vite` ^8.4.0, `@vitejs/plugin-react` ^6.3.0, `tailwindcss` ^4.3.5, `@tailwindcss/vite` ^4.3.5, `vite-plugin-pwa` ^2.0.0, `vite-plugin-singlefile` ^2.3.4, `vitest` ^5.1.2
- **npm Scripts:** `dev`, `build:pwa`, `build:offline`, `preview`, `test`, `test:watch` *(never run `npm audit fix --force` — breaks Vite 8 `vite-plugin-pwa`)*.

---

## 3. Hard Architecture Guardrails (Do Not Violate)
1. **Zero Exfiltration & Anti-XSS:** 100% in-browser RAM execution. Never use `innerHTML` or `dangerouslySetInnerHTML`. Never make network/DoH calls (`connect-src 'none'` in offline mode). External `Open` links require `new URL()` validation (`http:`/`https:` only) with `target="_blank" rel="noopener noreferrer"`. Never call `WebAssembly.compile`/`instantiate` (`wasmParser.js` is pure-JS byte parsing only). Never render `.svg` as `<img>` (raster-only `<= 256 KB` via `URL.createObjectURL` with race-proof `cancelled` cleanup + `revokeObjectURL`; delay download `revokeObjectURL` by `1500 ms` for Chromebook `file://`).
2. **Dual-Build CSP & Zero-Flash Theme (`vite.config.js`, `src/main.jsx`, `src/index.css`):**
   - `pwa`: `script-src 'self'`, `connect-src 'self'`, `worker-src 'self' blob:`, `img-src 'self' data: blob:`. Never put inline `<script>` in `index.html`; apply saved `data-theme` synchronously on line 1 of `src/main.jsx`.
   - `offline`: `viteSingleFile`, `generateBundle: { order: "post" }` hashing `script-src 'sha256-...'`, `connect-src 'none'`, `worker-src blob:`, `img-src data: blob:`. Never put raw literal closing script tags (`"scr" + "ipt"`) in JS strings/comments/regexes.
   - Theme tokens live on `:root` (`color-scheme: dark`) and `:root[data-theme="light"]` (`color-scheme: light`) outside `@layer base`, mapped via Tailwind v4 **`@theme inline`**. Use `wb-*` / `.wb-badge-*` / `.wb-ctx-*` / `.wb-banner-*` utilities (never Tailwind `dark:` media-query classes).
3. **UI-Free Engine & Clone-Safe Worker Parity:** `src/engine/` must stay 100% free of React/DOM imports. `AnalysisReport` must remain 100% `structuredClone`-safe (never attach raw `Uint8Array`/`ArrayBuffer`s to `report.files[]`; pass `binaryPreviewMap` out-of-band via `onBinaryPreviewMap`). Mirror `packageCache`, 3-file symbol LRU cache (evicted on mutations/close/load), `binaryPreviewMap` (`<= 15 MB` total, fresh `.slice().buffer` transfer), `FILE_UPDATED`, `INDEX_SYMBOLS`, `GET_BINARY_PREVIEW`, `HASH_FILE`, `SEARCH_FILES`, and `CLOSE_PACKAGE` identically in Worker and `file://` main-thread fallback modes.
4. **AST, Unpacker & Prototype Hardening:** Never pass `acorn-loose` ASTs into `astring` or `eslint-scope` (`import { analyze as analyzeScope } from "eslint-scope"` directly). Guard AST recursion (`MAX_TRANSFORM_DEPTH = 500`, `MAX_MEMBER_RESOLVE_DEPTH = 64`), numeric-literal member access, sparse loose-AST args, and untrusted keys via `Map`/`Set`/`Object.hasOwn`. Enforce selective decompression (`<= 1 GB` declared, `<= 300 MB` inflated, `<= 5 MB` text, `<= 4 MB` temporary `.wasm` discarded immediately after parsing, `<= 256 KB` non-WASM binary/extensionless probe, manifest-peeked DNR rulesets up to `5 MB`, `>200x` ratio cap above `512 KB`), reject `..`/`\0`/`__proto__`/`prototype`/`constructor` paths, and degrade gracefully to 16-byte slices in folder mode when hitting `300 MB`.
5. **Persistence & Quota Caps (`safeStorage.js`):** All `localStorage` keys use `crx_wb_` prefix with `try/catch` + in-memory `file://` fallback. Review bookmarks (`crx_wb_review_notes`) are capped at **40 packages LRU** (monotonic `updatedAt`), **100 notes/package**, **1,000 chars/note**, **90-char snippet**. Never commit private URL watchlists to Git.
6. **Zustand v5, Layout & CodeMirror 6 Stability:**
   - Subscribe with atomic selectors or `useShallow`; store lazy per-file text hashes in `fileHashesByPath` (never mutate `report.files[idx]`, which reloads `CodeViewer`'s `EditorState`).
   - All 3 pane wrappers in `App.jsx` must use `flex flex-col min-w-0` (never plain `grid` without column tracks); pane roots use `min-w-0 w-full flex-1`. Scroll the Tab Bar locally via `tabStripRef.scrollLeft` (never `scrollIntoView` on ancestors).
   - Mount `<CommandPalette />` and `<ShortcutsModal />` at `App.jsx` root (not inside `TopBar`, which hides in `Alt+Z` Focus Mode). Isolate all modals (`ExportModal`, `ShortcutsModal`, `CommandPalette`) in capture-phase `keydown`. Never bind `Ctrl+W` (use `Alt+W`).
   - Reconfigure `themeCompartment`, `indentCompartment` (viewport-only `ViewPlugin` `padding-right` for offset-safe `4 sp`), `fontSizeCompartment`, `wrapCompartment`, `flowGutterCompartment`, and `largeFileCompartment` (`foldGutter` + `highlightSelectionMatches({ maxMatches: 200 })` disabled on `> 1.2 MB` / `ultraLongLine`) without remounting `EditorView`. Keep `highlightSpecialChars()` always on (pure-DOM `[U+XXXX]` badges). Keep the 130-bucket Risk-Tick Rail as a flex sibling outside `.cm-scroller`. Throttle `Ln/Col` cursor events (`80 ms`) via `window` CustomEvent (never Zustand).

---

## 4. Architecture & File Map
- **Root / CI / Tests:** `package.json`, `vite.config.js`, `index.html`, `src/index.css`, `.github/workflows/deploy.yml`, `tests/engine.test.js` (32 fixtures), `tests/store.test.js` (3 fixtures), `PROJECT_STATE.md`, `CHANGELOG.md` , `ARCHITECTURE.md`.
- **Utilities (`src/utils/`):**
  - `safeStorage.js` — `crx_wb_` prefixed safe storage + in-memory fallback
  - `contextMeta.js` — `CONTEXT_META`, `getContextTooltip`
- **Pure Analysis Engine (`src/engine/` — 0 React/DOM imports):**
  - `wasmParser.js` — `WASM_PARSE_LIMITS`, `parseWasmBinary` (LEB128 Section 2 Imports & Section 7 Exports up to `4 MB`)
  - `crxUnpacker.js` — `UNPACK_LIMITS`, `sha256Hex` (Web Crypto + in-place pure-JS fallback), `bytesToChromeExtensionId`, `deriveExtensionIdFromPublicKey`, `deriveExtensionIdFromBase64Key`, `getRasterMimeType`, `extractDnrPathsFromManifestText`, `stripCommonWrapperDir`, `unpackCrx`, `prepareFolderEntries`
  - `manifestAuditor.js` — `sortContextsByPrecedence` (`SW > OFFSCREEN > UI > CS_ISOLATED > CS_MAIN > SANDBOX > WAR > UNKNOWN`), `parseAndFormatManifest`, `auditDnrRulesets`, `auditManifest` (bounded thin-loader propagation, unreferenced HTML `UI`, `manifestDeclaredPaths`)
  - `vendorAndEntropy.js` — `DEFAULT_IGNORE_GLOBS`, `classifyFile`, `assignPriorityGroup` (promotes manifest-declared `vendor/` entrypoints; routes `.svg` to `noise_assets`)
  - `astNormalizer.js` — 4-tier normalizer (`normalizeJavaScriptTier1A`, `lightFormatJs`, `hasUltraLongLine`, `isMinifiedJs`, JSON/HTML/CSS formatters)
  - `astAnalyzer.js` — `analyzeJavaScriptFile` (polyfill-aware `Map` matching, sinks, bridges with handler bounds, string + `TemplateLiteral` URLs), `extractUrlsFromCss`
  - `urlClassifier.js` — Offline reactive classifier (`Watchlist > Whitelist > Built-in`), `classifyUrls`, `splitUrlForDisplay`
  - `permissionApiMap.js` — `getPermissionRule`, `computePermissionUsageCounts` (core JS + static DNR)
  - `globalSearch.js` — `SEARCH_LIMITS` (`200+`/file, `18` previews/file, `1,000` stored), `searchCachedFiles`
  - `flowLinker.js` — `stitchMultiHopFlows` (pre-dedupe 2-hop chains, cap `25`), `linkCrossContextFlowsWithStats` (dedupe `occurrences`, wildcard `INFO` cap `60`)
  - `symbolIndexer.js` — `SYMBOL_INDEX_LIMITS` (`1.2 MB`), `indexFileSymbols` (`eslint-scope`), `findSymbolAtOffset` (O(log N))
  - `xmlExporter.js` — `GEMINI_PROMPT_PRESETS`, `stripMediaBase64`, `escapeXmlText`, `buildAnalystNotesXml`, `estimateSelectedTokens`, `exportChunkedGeminiXml`, `exportGeminiXml`, `buildExportZipBytes`
  - `runPipeline.js` — `FORMAT_TIER_LIMITS` (`4 MB` SW cap), `runPipeline` (`onBinaryPreviewMap`, `manifest.key` ID fallback, `HIDDEN_UNICODE_BIDI`, `SVG_ACTIVE_CONTENT`), `createPackageCacheFromReport`, `normalizeAndRescanFile`, `forceScanFile`, `rebuildDerivedPackageData`
- **Worker & Store:**
  - `src/worker/analysisWorker.js` & `src/worker/workerClient.js` — Handshake-guarded RPCs: `PING`, `CLOSE_PACKAGE`, `ANALYZE`, `ANALYZE_FOLDER`, `NORMALIZE_FILE`, `FORCE_SCAN_FILE`, `SEARCH_FILES`, `INDEX_SYMBOLS`, `GET_BINARY_PREVIEW`, `HASH_FILE`.
  - `src/store/useWorkbenchStore.js` — Report, Core Custom selection, `tokenStats`, shell/theme/pane-collapse/`codeFocusMode`/indent/font-size, 15-tab LRU (`openTabs`), jump history (`MAX_JUMP_HISTORY = 50`), `fileHashesByPath`, `fetchBinaryPreview`, `computeFileSha256`, `fetchFileSymbols`, URL lists, permission audit, Global Search, 40-package LRU `activeBookmarks`, `paletteMode`, and export options.
- **UI (`src/components/` + `src/`):**
  - `src/main.jsx` — Sync theme init + React 19 `StrictMode` mount
  - `src/App.jsx` — Collapsible 3-pane shell, dynamic grid/splitters, drag-and-drop archives & folders, global shortcuts (`Ctrl+P`/`Ctrl+K`, `Ctrl+Shift+O`, `Ctrl+Shift+F`, `Ctrl+B`, `Ctrl+Alt+B`, `Alt+W`, `Alt+Z`, `Alt+Left/Right`, `/`, `[`, `]`, `m`, `?`), root `<StatusBar />`, `<ShortcutsModal />`, `<CommandPalette />`
  - `TopBar.jsx` — Slim `h-11` header (Brand `v0.4.0`, Open menu, package identity, `Quick Open (Ctrl+P)`, pane toggles, theme toggle, `?`, Copy XML, Export Bundle)
  - `StatusBar.jsx` — 24px `h-6` bar (`MV{n}` · format, click-to-copy `Ext ID` & `sha256`, `Worker`/`Fallback`, throttled `Ln/Col`, `Spaces: 2/4`, `12/13/14px`, `Focus` toggle, parse/type pill, clickable token-budget pill)
  - `PackageExplorer.jsx` — 5 priority sections, icons, size badges, Trojan banner, context chips, tri-state selection, Rules drawer
  - `CodeViewer.jsx` — 15-tab bar (`← / →`, Pin, Close Others, `Alt+Z` toggle), Breadcrumbs, 2-row header (`Sinks: X/Y`, `Formatted/Raw`, on-demand actions, `Bookmark`, `SHA`, `Wrap`, `Copy`, `Find`), inline Note composer, always-on `[U+XXXX]` badges, `largeFileCompartment`, 130-bucket Risk-Tick Rail, `⇄` Flow Gutter + `Ctrl+Click` + 3-line target code previews
  - `BinaryForensicCard.jsx` — Tabular binary forensics, race-proof checkerboard raster preview (`<= 256 KB`), per-file SHA-256, pure-JS WASM Import/Export tables
  - `TriagePanel.jsx` — Collapsible Manifest Surface + `Notes (N)` Analyst Bookmarks drawer + 4 zero-clip tabs (`Flows`, `Finds`, `URLs`, `Search`) with 100-card pagination
  - `CommandPalette.jsx` — Fuzzy File Finder (`Ctrl+P`/`Ctrl+K`, top 50) + Symbol Outline (`Ctrl+Shift+O`/`@`, top 80)
  - `ExportModal.jsx` — Chunked XML preview/copy/`.txt`/`.zip`, `includeInfoFlows`, `includeAnalystNotes` (`<analyst_notes>`), prompt presets
  - `ShortcutsModal.jsx` — Capture-isolated `?` keybinding cheatsheet

---

## 5. `AnalysisReport` Data Contract (`schemaVersion: "0.3.0"`)
- `metadata`: `{ fileName, format ("CRX3"|"CRX2"|"ZIP"|"FOLDER"), sha256, extensionId, extensionIdSource ("crx3-header"|"crx2-pubkey"|"manifest-key"|null), packageBytes, strippedWrapperDir, manifestParseStatus, name, rawName, description, version, manifestVersion, defaultLocale, permissions[], optionalPermissions[], hostPermissions[], optionalHostPermissions[], externallyConnectable, chromeSettingsOverrides, contentScriptMatches[], dnrRulePaths[], manifestEntrypoints[], dnrSummary, permissionUsage }`
- `files[]`: `{ path, isBinary, isWasm, bytes, compressedBytes, magicHex, wasmMeta ({ ok, version, imports[], exports[], importCount, exportCount, sectionCounts, truncated } | null), sha256, content, rawContent, skippedReason, contexts[], isManifestEntrypoint, parseMode, formatTier, normalizationMode, deobfuscationStats, isMinified, forceScanned, sinks[], isVendor, isLocale, isMeta, isIgnoredByGlob, noiseReason, entropy, highEntropy, isObfuscated, obfuscationReasons[], hasTrojanApi, trojanMatches[], priorityGroup }`
- `endpoints[]`: `{ id, file, line, column, context, channel, role, api, keys[], nearbySinks[], handlerStartLine, handlerEndLine, snippet }`
- `flows[]`: `{ id, channel, key, risk, reason, sender, receiver, occurrences }`
- `flowChains[]`: `{ id, risk, route, reason, hop1, hop2, targetSinks[] }`
- `findings[]`: `{ id, severity, ruleId, file, line, context, message }` (incl. `HIDDEN_UNICODE_BIDI`, `SVG_ACTIVE_CONTENT`, enriched `BINARY_WASM_PRESENT`)
- `urls[]` & `cssUrls[]`: `{ url, file, line, context }`
- `stats`: `{ totalEntries, textFiles, binaryFiles, wasmFiles, vendorFiles, localeFiles, trojanVendorFiles, obfuscatedFiles, jsFilesParsed, looseFallbacks, skippedOversizedJs, skippedVendorJs, tier1AFiles, tier1BFiles, tier2Files, tier3Files, normalizedFiles, forceScannedFiles, cssUrlCount, dnrRulesets, dnrTotalRules, omittedWildcardFlows, durationMs }`