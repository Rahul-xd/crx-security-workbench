# Charlotte — Browser-Based CRX Security Workbench (`v0.4.0`)

**Charlotte** is a 100% client-side static security analysis workbench for Chrome extensions (`.crx`, `.zip`, and unpacked folders). It runs entirely in browser RAM with zero backend uploads, compiling from a single Vite + React 19 codebase into both a hosted **HTTPS Progressive Web App (PWA)** and an **air-gapped single-file HTML bundle** (`charlotte-offline.html`) built for locked-down `file://` environments.

- **Live PWA:** [https://rahul-xd.github.io/crx-security-workbench/](https://rahul-xd.github.io/crx-security-workbench/)
- **Air-Gapped Offline Build:** Download `charlotte-offline.html` from the rolling [`offline-latest` GitHub Release](https://github.com/Rahul-xd/crx-security-workbench/releases/tag/offline-latest)
- **Deep Dive:** [Architecture Handbook (`ARCHITECTURE.md`)](./ARCHITECTURE.md) · [Changelog & Fixes (`CHANGELOG.md`)](./CHANGELOG.md) · [Active Spec (`PROJECT_STATE.md`)](./PROJECT_STATE.md)
<!-- 

---
## Screenshots

Drop 2–3 screenshots into `docs/screenshots/` and uncomment the lines below -->
<!--
![Charlotte Dark Mode — 3-Pane Security Workbench](docs/screenshots/workbench-dark.png)
![Charlotte Light Mode — Pure-JS WASM Imports/Exports & Risk Rail](docs/screenshots/wasm-light.png)
![Charlotte Focus Mode (Alt+Z) — Command Palette & Flow Preview](docs/screenshots/focus-palette.png)
-->

---

## Key Capabilities

### Zero-Exfiltration Forensics & Large-CRX Safety
- **CRX3 / CRX2 / ZIP / Unpacked Folder Ingestion:** Selective decompression via `fflate` enforces strict memory and ZIP-bomb guardrails (`1 GB` declared archive ceiling, `300 MB` inflated RAM cap, `>200x` ratio cap above `512 KB`, `..`/`\0`/`__proto__` path rejection) so `250 MB+` official extensions unpack smoothly without crashing the tab.
- **Chrome Extension ID Derivation:** Extracts the 32-character Extension ID (`a–p`) directly from CRX3 Protobuf `CrxFileHeader` (`signed_header_data` → `crx_id` / RSA & ECDSA `public_key`), CRX2 DER public keys, or Base64 `manifest.key` fallbacks.
- **Pure-JS WebAssembly Parser:** Statically parses `.wasm` Section 2 (Host Imports, flagging sensitive host-I/O names) and Section 7 (Exports) up to `4 MB` via a bounds-checked LEB128/UTF-8 reader—**never** calling `WebAssembly.compile()` or `instantiate()`.
- **Worker-Only Raster Previews & Per-File SHA-256:** Lazily previews `<= 256 KB` raster images (`.png`, `.jpg`, `.gif`, `.webp`, `.ico` — strictly excluding `.svg`) on a checkerboard backdrop with guaranteed Blob URL revocation, plus Web Crypto / in-place pure-JS SHA-256 hashing on opaque `file://` origins.
- **Trojan-Source & SVG Hardening:** Flags `HIDDEN_UNICODE_BIDI` (`HIGH`) bidi overrides and zero-width characters (rendering always-on `[U+XXXX]` pills in the editor) and scans `.svg` assets for active markup (`SVG_ACTIVE_CONTENT`).

### Static AST Analysis & Cross-Context Tracing
- **4-Tier JS Normalization & Deobfuscation:** Automatically formats and statically deobfuscates custom JS (`acorn` + bottom-up `astring` transforms for escapes, concats, safe `atob`/`fromCharCode`, and bracket props, plus fast `lightFormatJs` for large bundles) while preserving untouched `Raw Original` source and 1:1 line-number alignment.
- **Multi-Hop Flow Stitching:** Traces `runtime.sendMessage`, `tabs.sendMessage`, `window.postMessage`, `connect`, and `storage` bridges across execution contexts (`SW > OFFSCREEN > UI > CS_ISOLATED > CS_MAIN > SANDBOX > WAR`), stitching escalating 2-hop trust-boundary chains (`CS_MAIN/WAR → CS_ISOLATED → SW`, `SANDBOX → UI/CS_ISOLATED → SW`) with handler line containment.
- **MV3 DNR & Permission Auditing:** Pre-formats and audits `declarativeNetRequest` static JSON rulesets (flagging CSP/security-header stripping, auth tampering, and redirects) and provides clickable Manifest Permission pills backed by polyfill-aware core-JS + DNR usage counts.
- **Reactive Offline URL Triage:** Classifies extracted JS, `TemplateLiteral`, and CSS URLs with strict precedence (**User Watchlist > User Whitelist > Built-in heuristics**) and local JSON import/export (`charlotte-url-lists.json`).
- **Trojan Vendor Detection:** Flags skipped vendor/locale bundles that invoke privileged extension APIs and promotes manifest-declared `vendor/` entrypoints automatically into core review scope.

### VS Code-Grade Analyst Ergonomics
- **Zero-Flash Light & Dark Themes:** Tailwind v4 `@theme inline` semantic tokens with synchronous CSP-safe initialization and live CodeMirror 6 `themeCompartment` switching.
- **Power Navigation:** Root-mounted **Command Palette** (`Ctrl+P`/`Ctrl+K` Fuzzy File Finder + `Ctrl+Shift+O`/`@` Symbol Outline via `eslint-scope` 3-file LRU), clickable `⇄` Flow Gutter with zero-RPC **3-line target code previews**, token-first `Ctrl+Click` Go-to-Definition/References, and `Alt+Left`/`Alt+Right` jump history.
- **Distraction-Free Code Review:** 15-tab bar (`Alt+W`, Pin, Close Others), collapsible sidebars (`Ctrl+B` / `Ctrl+Alt+B`), **`Alt+Z` Fullscreen Code Focus Mode**, 130-bucket **Risk-Tick Rail**, offset-safe configurable visual indentation (`Spaces: 2 / 4`) and font size (`12 / 13 / 14px`), and `largeFileCompartment` guards for `> 1.2 MB` files.
- **Review Bookmarks & Chunked Gemini XML Export:** Save `sha256`-keyed line bookmarks/notes (`m`, 40-package LRU in `localStorage`) and export priority-ordered, line-numbered, media-Base64-stripped XML bundles (with `<multi_hop_chains>` and `<analyst_notes>`) split by token budget (`60K` / `120K` / `200K` / Single) as `.txt` or multi-part `.zip`.

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+P` / `Ctrl+K` | Fuzzy File Finder (works in Focus Mode) |
| `Ctrl+Shift+O` / `@` | Symbol Outline for active JS file |
| `Ctrl+Click` / `Cmd+Click` | Go to definition, references, or cross-context flow target |
| `Alt+Left` / `Alt+Right` | Jump history back / forward |
| `[` / `]` | Previous / next flagged sink in active file |
| `m` | Bookmark / add analyst note on current canonical line |
| `Ctrl+F` | Find in active file (live match counter) |
| `Ctrl+Shift+F` | Global Worker search across package files |
| `Alt+Z` | Toggle Fullscreen Code Focus Mode |
| `Ctrl+B` / `Ctrl+Alt+B` | Toggle Package Explorer / Triage Panel |
| `Alt+W` / Middle-click | Close active / clicked tab |
| `/` | Focus Package Explorer path filter |
| `?` | Open Keyboard Shortcuts cheatsheet |

---

## Architecture Overview

Charlotte is structured into four isolated layers so the analysis engine remains 100% pure JavaScript (zero React/DOM imports) and testable directly in Node.js:

1. **Utilities (`src/utils/`):** `safeStorage.js` (`crx_wb_` prefixed `localStorage` with `file://` in-memory fallback) and `contextMeta.js`.
2. **Pure Analysis Engine (`src/engine/`):** `crxUnpacker.js`, `wasmParser.js`, `manifestAuditor.js`, `vendorAndEntropy.js`, `astNormalizer.js`, `astAnalyzer.js`, `permissionApiMap.js`, `urlClassifier.js`, `flowLinker.js`, `symbolIndexer.js`, `globalSearch.js`, `xmlExporter.js`, and `runPipeline.js`.
3. **Bridge (`src/worker/` + `src/store/`):** Handshake-guarded Web Worker RPC (`PING`/`PONG` 1.5s probe with automatic chunked main-thread fallback on blocked `file://` profiles) + Zustand v5 store (`useWorkbenchStore.js`).
4. **UI (`src/components/` + `src/App.jsx`):** React 19 + CodeMirror 6 workbench panels (`TopBar`, `PackageExplorer`, `CodeViewer`, `BinaryForensicCard`, `TriagePanel`, `StatusBar`, `CommandPalette`, `ExportModal`, `ShortcutsModal`).

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the full step-by-step data flow trace and developer modification guide.

---

## Security & Privacy Model

- **Zero Network Exfiltration:** `build:offline` injects `connect-src 'none'` and post-bundle `script-src 'sha256-...'` CSP headers; `build:pwa` enforces strict `script-src 'self'` with zero inline `<script>` tags.
- **Anti-XSS:** Zero `innerHTML` or `dangerouslySetInnerHTML` anywhere in the codebase; external URL `Open` links are strictly validated to `http:`/`https:` with `rel="noopener noreferrer"`.
- **Automated CI Gate:** Every push to `main` runs `npm test` (Vitest security regression suite covering unpacker limits, CVE-2026-45820, WASM parsing, CRX3/CRX2 IDs, `HIDDEN_UNICODE_BIDI`, polyfill AST normalization, 2-hop chains, symbol indexing, and `<analyst_notes>` XML escaping) before deploying GitHub Pages and the offline release.

---

## Local Development & Builds

Requires **Node.js >= 20.19.0** (Vite 8).

```bash
# Install dependencies
npm ci

# Run Vitest security regression suite
npm test

# Start local dev server
npm run dev

# Build primary HTTPS Static PWA (outputs to dist/)
npm run build:pwa

# Build air-gapped single-file offline HTML (outputs to dist-offline/index.html)
npm run build:offline
```

---

## Roadmap

- **`v0.5.0` (Planned):** Canonical Extension Update Diff Mode (`prev.crx` vs. `next.crx`) with Triage Delta Summary (new permissions, domains, sinks, and multi-hop chains) powered by read-only `@codemirror/merge`, plus optional 2-Pane Split View.