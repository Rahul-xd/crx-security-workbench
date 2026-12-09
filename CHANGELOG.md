# Charlotte (CRX Security Workbench) — Changelog & Regression Fixes

## Release History

### `v0.4.0` (2026-12-09) — Zero-Dependency Forensics, VS Code Shell, Light/Dark Theme & Power Navigation
Zero new npm dependencies added across all three phases (`4A`, `4B`, `4C`); verified across `npm test`, `dev`, `build:pwa`, and `build:offline` (`file://`).

- **Phase 4A — Zero-Dep Forensics & Engine:**
  - Pure-JS `src/engine/wasmParser.js` (bounds-checked LEB128/UTF-8 parser extracting Section 2 Imports & Section 7 Exports up to `4 MB`, zero `WebAssembly.*` calls).
  - CRX3 Protobuf wire reader (`signed_header_data` → `crx_id` + RSA/ECDSA `public_key` fallback), CRX2 DER pubkey derivation, and Base64 `manifest.key` fallback for derived Chrome Extension ID (`metadata.extensionId` + `extensionIdSource`).
  - Temporary `<= 4 MB` `.wasm` inflation (discarding raw bytes after parsing `wasmMeta` + precomputing binary SHA-256) and Worker-only `binaryPreviewMap` (`<= 256 KB` rasters excluding `.svg`, `15 MB` cap, folder parity with 300 MB graceful 16-byte degradation).
  - `HIDDEN_UNICODE_BIDI` (`HIGH`) Trojan-Source bidi/zero-width Unicode rule scanning custom files + `manifest.json` (with `rawContent` fallback).
  - Lazy Worker/fallback `GET_BINARY_PREVIEW` (non-detaching `.slice().buffer` transfer) and `HASH_FILE` RPCs + non-remounting `fileHashesByPath` store cache + 4 Vitest fixtures.
- **Phase 4B — VS Code Shell, Semantic Light/Dark Theme, Focus Mode & Signal Density:**
  - Tailwind v4 `@theme inline` Dark/Light semantic token system (`color-scheme` parity, `.wb-badge-*`, `.wb-ctx-*`, `.wb-banner-*`, `.wb-checkerboard`) + CSP-safe zero-flash `src/main.jsx` sync init + CodeMirror `themeCompartment`.
  - Slim `TopBar.jsx` (`h-11`), 24px `StatusBar.jsx` (`MV{n}`, `Ext ID`, `sha256`, `Worker`, throttled `Ln/Col`, `Spaces: 2/4`, `12/13/14px`, `Focus`, tokens), and capture-isolated `?` `ShortcutsModal.jsx`.
  - Collapsible panes (`Ctrl+B` / `Ctrl+Alt+B`, dynamic grid tracks hiding adjacent splitters, auto-uncollapse on `/` & `Ctrl+Shift+F`), **`Alt+Z` Fullscreen Code Focus Mode**, active-pane focus ring, and 15-tab bar (`Alt+W`, Pin, middle-click, Close Others, duplicate-basename disambiguation, safe local `tabStripRef.scrollLeft`).
  - Offset-safe viewport-only `4 sp` visual indentation `ViewPlugin`, configurable `12/13/14px` font size, compact `11px` line numbers/gutters, extracted tabular `BinaryForensicCard.jsx` (checkerboard raster previews, WASM Import/Export tables, SHA-256), and collapsible Manifest Surface + Lazygit/cgit `TriagePanel` density.
- **Phase 4C — Command Palette, Risk Rail, Special-Char / Large-File Guards & Review Notes:**
  - `sha256`-keyed Review Bookmarks & Notes (`40`-package monotonic LRU in `safeStorage.js`, `100`/pkg cap, `1,000`-char note, `90`-char snippet), inline `m` composer (canonical-only), `Notes (N)` drawer in `TriagePanel` (keeping 4 zero-clip tabs), and `<analyst_notes>` XML export + token estimation parity + Vitest fixtures.
  - Root-mounted `CommandPalette.jsx` (`Ctrl+P`/`Ctrl+K` Fuzzy File Finder capped at top `50`, `Ctrl+Shift+O`/`@` Symbol Outline reusing Worker 3-file LRU capped at `80`, works in `Alt+Z` Focus Mode) + functional `Quick Open` TopBar pill.
  - Always-on `highlightSpecialChars()` pure-DOM `[U+XXXX]` Trojan-Source badges, `largeFileCompartment` gating `foldGutter()` & `highlightSelectionMatches({ maxMatches: 200 })` on `> 1.2 MB` / `ultraLongLine`, 0-KB 130-bucket Risk-Tick Rail outside `.cm-scroller`, and zero-RPC 3-line target code snippet previews inside `⇄` Flow Gutter / `Ctrl+Click` popovers.

### `v0.3.0` (2026-12-07) — Charlotte Rebrand, Large-CRX Hardening, Multi-Hop Chains & Symbol Navigation
- **Phase 3A:** Rebranded to **Charlotte** (`charlotte-offline.html`), offline reactive `urlClassifier.js` + Watchlist/Whitelist JSON manager + `TemplateLiteral` URLs, `permissionApiMap.js` + clickable Manifest Permission audit pills, non-starving `200+` Global Search, Explorer `>= 50 KB` size badges.
- **Phase 3A.5:** Upgraded `fflate` to `^0.8.3` (`CVE-2026-45820`), selective decompression (`1 GB` declared / `300 MB` inflated), in-place pure-JS SHA-256, manifest-first DNR peek, `Map`-hardened polyfill normalization, flow dedupe & `60`-flow wildcard cap, compact XML (`includeInfoFlows: false`), `.svg` → `noise_assets` + `SVG_ACTIVE_CONTENT`, 100-card `TriagePanel` pagination.
- **Phase 3B:** Vitest CI gate (`tests/engine.test.js`), strict primary-context precedence, bounded thin-loader propagation, unreferenced HTML `UI` tagging, manifest-declared `vendor/` entrypoint promotion, `4 MB` SW auto-AST ceiling, pre-dedupe 2-hop `stitchMultiHopFlows()`, `contextMeta.js` tooltips, Explorer icons, strict `http(s)://` Open links, filter-synced `Sinks: X/Y` stepper.
- **Phase 3C:** `symbolIndexer.js` (`eslint-scope` + `eslint-visitor-keys`, 3-file LRU) powering `⇄` Flow Gutter, unified token-first `Ctrl+Click`, viewport-flipping popover, Back/Forward jump history (`Alt+Left`/`Alt+Right`), and 2-row 1366px header.

### `v0.2.0` (2026-12-06) — Priority Explorer, 4-Tier Normalizer, DNR Auditor & Chunked XML Exporter
- Priority-Grouped Explorer + Core Custom selection, `safeStorage.js`, `vendorAndEntropy.js` (Trojan vendor API check), unpacked folder ingestion, 4-tier `astNormalizer.js`, MV3 DNR static ruleset auditor, Worker-backed Global Search, custom dark `Ctrl+F`, category-grouped Sinks drawer, pointer-capture splitters, shortcuts, and chunked Gemini XML exporter + `ExportModal.jsx` + `.zip` download.

### `v0.1.0` (2026-12-05) — Initial Dual-Mode Vertical Slice
- Dual-mode Vite PWA + air-gapped single-file HTML (`file://`), pure-JS engine, handshake-guarded Web Worker RPC, Zustand v5 store, React 19 + CodeMirror 6 3-pane UI, GitHub Actions CI/CD.

---

## Manual Fixes Log (Do Not Revert)
1. **`src/index.css`:** Fixed malformed `- {` selector to `* {` for Tailwind CSS v4.
2. **`vite.config.js` (`modeCspPlugin`):** Changed `generateBundle` to `order: "post"` so SHA-256 hashing runs after `vite-plugin-singlefile`.
3. **`vite.config.js` (`analysisWorkerVirtualPlugin`):** Root-relative `"/src/worker/analysisWorker.js"` to avoid Windows `C:/` URL errors.
4. **`src/engine/astAnalyzer.js`:** Hardened `window.postMessage` detection via `isWindowPostMessageCall()`.
5. **`src/components/CodeViewer.jsx`:** Tracked `{ file, viewMode }` by object reference in `loadedDocRef` (fixed stale doc on 2nd upload).
6. **`src/store/useWorkbenchStore.js`:** `setActivePath()` clears `jumpTarget: null` and resets `activeViewMode: "canonical"`.
7. **Downloads (`TopBar`/`ExportModal`/`TriagePanel`):** Delayed `URL.revokeObjectURL` (`1500 ms`) for Chromebook `file://` downloads.
8. **`vendorAndEntropy.js` / `runPipeline.js`:** Raised `HIGH_ENTROPY_THRESHOLD` to `5.7` scoped to custom JS only.
9. **`PackageExplorer.jsx`:** Replaced controlled `<details>` with React `useState` (`openSections` + `FolderGroup`).
10. **`useWorkbenchStore.js`:** Recomputed `priorityGroup` inside `setIgnoreGlobs()`.
11. **`runPipeline.js`:** Applied Tier 1A `astring` only when `file.isMinified || transformCount > 0` (preserving comments).
12. **`astNormalizer.js`:** Excluded numeric-literal objects from bracket-property unwrapping.
13. **`CodeViewer.jsx`:** Added `lastScrolledNonceRef` so wrap toggles never re-scroll to old jumps.
14. **`manifestAuditor.js`:** Capped automatic DNR JSON pretty-printing at `<= 512 KB` and `<= 2,000` rules.
15. **`App.jsx`:** Split `isFormInputElement` vs `isInsideCodeMirror` so `[`, `]`, `/`, `m` work inside read-only CodeMirror.
16. **`xmlExporter.js`:** Replaced `"x".repeat(totalChars)` with direct division in `estimateTokens`.
17. **`.github/workflows/deploy.yml`:** Added `npm test` gate and rolling `charlotte-offline.html` release artifact.
18. **`workerClient.js`:** Forwarded `permissionUsage` and `flowChains` in `FILE_UPDATED`.
19. **`urlClassifier.js`:** Dotless Watchlist substring matching + `"xfa.org"` XML namespace safelist.
20. **`package.json` / `crxUnpacker.js`:** `fflate ^0.8.3`, in-place SHA-256, selective decompression, manifest-first DNR peek, `__proto__`/`..` path hardening.
21. **`astAnalyzer.js`:** `Map`-backed `CHROME_NAMESPACE_METHODS`, `Object.hasOwn`, depth-64 member resolution cap, sparse loose-AST arg guards, adjacent `TemplateLiteral` URL splitting.
22. **`vendorAndEntropy.js`:** Broadened `HASHED_VENDOR_FILE_RE` for framework-wrapped Lottie, `pdf.worker`, `monaco`, `tesseract`.
23. **`tests/engine.test.js`:** Aligned fixture assertions to exact engine contracts.
24. **`runPipeline.js`:** Cleared `hasTrojanApi` when `isManifestEntrypoint` is true.
25. **`CodeViewer.jsx`:** Synced `[` / `]` listener with active `sinkSeverityFilter` / `activeStepList`.
26. **`symbolIndexer.js`:** Direct named `import { analyze as analyzeScope } from "eslint-scope"` (zero Rolldown warnings).
27. **`wasmParser.js`:** Separated `> 4 MB` failure into `reason: "exceeds_size_limit"`.
28. **`crxUnpacker.js` & `App.jsx`:** Dotfile guard in `getRasterMimeType()` + graceful 16-byte slice degradation on 300 MB folder RAM cap.
29. **`useWorkbenchStore.js`:** Dedicated `fileHashesByPath: {}` so lazy text hashing never remounts `CodeViewer`.
30. **`src/index.css`:** Restored `* {` scrollbar rule, calibrated dark `--wb-accent: #0284c7`, `!important` on semantic `var(--cm-*)` line highlights, compact `11px` line numbers/gutters.
31. **`App.jsx` & pane roots:** Replaced plain `grid` pane wrappers with `flex flex-col min-w-0` (fixing horizontal clipping in `CodeViewer` and `TriagePanel`).
32. **`CodeViewer.jsx`:** Replaced `activeTabRef.scrollIntoView()` with local `tabStripRef.scrollLeft` (fixing left-shift with 6+ tabs).
33. **`TriagePanel.jsx`:** Replaced OS-media `dark:text-emerald-400` with `text-emerald-500`; keyed `manifestExpanded` reset to `report?.metadata?.sha256`.
34. **`StatusBar.jsx`:** Delayed `"charlotte:open-export"` via `setTimeout(..., 0)` when exiting Focus Mode.
35. **`CommandPalette.jsx`:** Aligned all tokens to `src/index.css` `@theme inline` (`wb-ctx-cs-iso`, `wb-badge-info`/`wb-badge-purple`, `text-wb-text-muted`, `hover:bg-wb-surface`, `bg-wb-elevated`/`bg-wb-chrome`/`bg-wb-panel`/`bg-wb-base`).
36. **`useWorkbenchStore.js`:** Added monotonic `nextReviewNotesTimestamp()` for 40-package bookmark LRU ordering.
37. **`ExportModal.jsx` & `TriagePanel.jsx`:** Blocked `m`, `Ctrl+P`, `Ctrl+K`, and `Ctrl+Shift+O` in `ExportModal` capture phase; added `flex-wrap` to `TriagePanel`'s Manifest header for 280px narrow safety.