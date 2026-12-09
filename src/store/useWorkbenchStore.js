import { create } from "zustand";
import {
  analyzePackage,
  analyzeFolder,
  closePackage,
  normalizeFileInPackage,
  forceScanFileInPackage,
  searchFilesInPackage,
  indexFileSymbolsInPackage,
  getBinaryPreviewInPackage,
  hashFileInPackage,
} from "../worker/workerClient.js";
import {
  estimateSelectedTokens,
  exportGeminiXml,
  exportChunkedGeminiXml,
  GEMINI_PROMPT_PRESETS,
} from "../engine/xmlExporter.js";
import {
  DEFAULT_IGNORE_GLOBS,
  parseIgnoreGlobs,
  matchesIgnoreGlobs,
  assignPriorityGroup,
} from "../engine/vendorAndEntropy.js";
import {
  normalizeDomainRule,
  parseDomainListInput,
} from "../engine/urlClassifier.js";
import { getPermissionRule } from "../engine/permissionApiMap.js";
import {
  storageGet,
  storageSet,
  storageRemove,
  storageGetJson,
  storageSetJson,
} from "../utils/safeStorage.js";

const IGNORE_GLOBS_STORAGE_KEY = "ignore_globs";
const SELECTION_RULES_STORAGE_KEY = "selection_rules";
const EXPORT_OPTIONS_STORAGE_KEY = "export_options";
const WORD_WRAP_STORAGE_KEY = "word_wrap";
const LEFT_PANE_WIDTH_KEY = "left_pane_width";
const RIGHT_PANE_WIDTH_KEY = "right_pane_width";
const URL_WATCHLIST_STORAGE_KEY = "url_watchlist";
const URL_WHITELIST_STORAGE_KEY = "url_whitelist";
const HIDE_SAFE_URLS_STORAGE_KEY = "hide_safe_urls";
const THEME_STORAGE_KEY = "theme";
const EXPLORER_COLLAPSED_KEY = "explorer_collapsed";
const TRIAGE_COLLAPSED_KEY = "triage_collapsed";
const EDITOR_INDENT_STORAGE_KEY = "editor_indent";
const EDITOR_FONT_SIZE_STORAGE_KEY = "editor_font_size";
const MAX_OPEN_TABS = 15;
const REVIEW_NOTES_STORAGE_KEY = "review_notes";
export const MAX_BOOKMARK_PACKAGES = 40;
export const MAX_BOOKMARKS_PER_PKG = 100;
export const MAX_NOTE_CHARS = 1000;
export const MAX_SNIPPET_CHARS = 90;

export const PANE_WIDTH_LIMITS = {
  LEFT_DEFAULT: 310,
  LEFT_MIN: 220,
  LEFT_MAX: 520,
  RIGHT_DEFAULT: 380,
  RIGHT_MIN: 280,
  RIGHT_MAX: 620,
};

const JS_EXT_RE = /\.(js|mjs|cjs|ts|jsx|tsx)$/i;
const HTML_EXT_RE = /\.html?$/i;
const JSON_EXT_RE = /\.json$/i;
const CSS_EXT_RE = /\.css$/i;

export const DEFAULT_SELECTION_RULES = {
  maxKb: 0, // 0 = unlimited
  includeJs: true,
  includeHtml: true,
  includeJson: true,
  includeCss: true,
  includeVendor: false,
  includeLocale: false,
  riskyOnly: false,
};

export const DEFAULT_EXPORT_OPTIONS = {
  maxTokensPerChunk: 120000, // 0 = single file
  stripMediaB64: true,
  useCanonicalContent: true,
  includeInfoFlows: false,
  includeAnalystNotes: true,
  promptPreset: "none",
};

export const DEFAULT_GLOBAL_SEARCH_OPTIONS = {
  isRegex: false,
  caseSensitive: false,
  wholeWord: false,
  scope: "all", // "all" | "selected" | "core"
};

const EMPTY_TOKEN_STATS = {
  selectedCount: 0,
  totalChars: 0,
  approxTokens: 0,
};

let activeRunCounter = 0;
let searchRunCounter = 0;
let jumpNonceCounter = 0;

const MAX_JUMP_HISTORY = 50;

function normalizeSafeLine(line) {
  return Math.max(
    1,
    Number.isFinite(Number(line)) ? Math.trunc(Number(line)) : 1
  );
}

function appendHistoryEntry(stack, path, line) {
  if (!path) return stack;
  const safeLine = normalizeSafeLine(line);
  const last = stack[stack.length - 1];
  if (last && last.path === path && last.line === safeLine) {
    return stack;
  }
  const next = [...stack, { path, line: safeLine }];
  return next.length > MAX_JUMP_HISTORY
    ? next.slice(next.length - MAX_JUMP_HISTORY)
    : next;
}

function clampNumber(value, min, max, fallback) {
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, Math.round(num)));
}

function dedupeNormalizedRules(items) {
  const out = [];
  const seen = new Set();
  for (const item of items ?? []) {
    const norm = normalizeDomainRule(item);
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

function loadInitialDomainList(storageKey) {
  const saved = storageGetJson(storageKey, null);
  if (!Array.isArray(saved)) return [];
  return dedupeNormalizedRules(saved);
}

function loadInitialHideSafeUrls() {
  return storageGet(HIDE_SAFE_URLS_STORAGE_KEY, "true") !== "false";
}

function sanitizeExportOptions(raw, base = DEFAULT_EXPORT_OPTIONS) {
  const src = raw && typeof raw === "object" ? raw : {};
  const rawMaxTokens =
    src.maxTokensPerChunk !== undefined ? Number(src.maxTokensPerChunk) : base.maxTokensPerChunk;
  const maxTokensPerChunk =
    Number.isFinite(rawMaxTokens) && rawMaxTokens >= 0
      ? Math.trunc(rawMaxTokens)
      : base.maxTokensPerChunk;

  const presetCandidate =
    typeof src.promptPreset === "string" ? src.promptPreset : base.promptPreset;
  const promptPreset = Object.prototype.hasOwnProperty.call(GEMINI_PROMPT_PRESETS, presetCandidate)
    ? presetCandidate
    : "none";

  return {
    maxTokensPerChunk,
    stripMediaB64:
      typeof src.stripMediaB64 === "boolean" ? src.stripMediaB64 : base.stripMediaB64,
    useCanonicalContent:
      typeof src.useCanonicalContent === "boolean"
        ? src.useCanonicalContent
        : base.useCanonicalContent,
    includeInfoFlows:
      typeof src.includeInfoFlows === "boolean"
        ? src.includeInfoFlows
        : base.includeInfoFlows,
    includeAnalystNotes:
      typeof src.includeAnalystNotes === "boolean"
        ? src.includeAnalystNotes
        : base.includeAnalystNotes,
    promptPreset,
  };
}

function loadInitialIgnoreGlobs() {
  const saved = storageGet(IGNORE_GLOBS_STORAGE_KEY, null);
  return typeof saved === "string" ? saved : DEFAULT_IGNORE_GLOBS;
}

function loadInitialWordWrap() {
  return storageGet(WORD_WRAP_STORAGE_KEY, "false") === "true";
}

function loadInitialLeftPaneWidth() {
  return clampNumber(
    storageGet(LEFT_PANE_WIDTH_KEY, null),
    PANE_WIDTH_LIMITS.LEFT_MIN,
    PANE_WIDTH_LIMITS.LEFT_MAX,
    PANE_WIDTH_LIMITS.LEFT_DEFAULT
  );
}

function loadInitialRightPaneWidth() {
  return clampNumber(
    storageGet(RIGHT_PANE_WIDTH_KEY, null),
    PANE_WIDTH_LIMITS.RIGHT_MIN,
    PANE_WIDTH_LIMITS.RIGHT_MAX,
    PANE_WIDTH_LIMITS.RIGHT_DEFAULT
  );
}

function applyThemeToDocument(theme) {
  if (typeof document === "undefined" || !document.documentElement) return;
  document.documentElement.dataset.theme = theme;
  document.documentElement.classList.toggle("dark", theme === "dark");
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) {
    metaTheme.setAttribute("content", theme === "light" ? "#f1f5f9" : "#0b1120");
  }
}

function loadInitialTheme() {
  return storageGet(THEME_STORAGE_KEY, "dark") === "light" ? "light" : "dark";
}

function loadInitialExplorerCollapsed() {
  return Boolean(storageGetJson(EXPLORER_COLLAPSED_KEY, false));
}

function loadInitialTriageCollapsed() {
  return Boolean(storageGetJson(TRIAGE_COLLAPSED_KEY, false));
}

function loadInitialEditorIndentSize() {
  return Number(storageGet(EDITOR_INDENT_STORAGE_KEY, "2")) === 4 ? 4 : 2;
}

function loadInitialEditorFontSize() {
  const saved = Number(storageGet(EDITOR_FONT_SIZE_STORAGE_KEY, "13"));
  return saved === 12 || saved === 14 ? saved : 13;
}

function orderTabsPinnedFirst(tabs) {
  const pinned = [];
  const unpinned = [];
  for (const tab of tabs) {
    if (tab.pinned) pinned.push(tab);
    else unpinned.push(tab);
  }
  return [...pinned, ...unpinned];
}

function ensureTabOpen(openTabs, path, activePath) {
  if (!path) return openTabs;
  if (openTabs.some((t) => t.path === path)) {
    return openTabs;
  }

  const next = orderTabsPinnedFirst([...openTabs, { path, pinned: false }]);

  while (next.length > MAX_OPEN_TABS) {
    let evictIdx = next.findIndex(
      (t) => !t.pinned && t.path !== activePath && t.path !== path
    );
    if (evictIdx === -1) {
      evictIdx = next.findIndex((t) => t.path !== activePath && t.path !== path);
    }
    if (evictIdx === -1) {
      evictIdx = next.findIndex((t) => t.path !== path);
    }
    if (evictIdx === -1) {
      evictIdx = 0;
    }
    next.splice(evictIdx, 1);
  }

  return next;
}

function loadInitialSelectionRules() {
  const saved = storageGetJson(SELECTION_RULES_STORAGE_KEY, null);
  if (!saved || typeof saved !== "object") {
    return { ...DEFAULT_SELECTION_RULES };
  }
  const maxKb = Number(saved.maxKb);
  return {
    maxKb: Number.isFinite(maxKb) && maxKb >= 0 ? Math.trunc(maxKb) : 0,
    includeJs: typeof saved.includeJs === "boolean" ? saved.includeJs : true,
    includeHtml: typeof saved.includeHtml === "boolean" ? saved.includeHtml : true,
    includeJson: typeof saved.includeJson === "boolean" ? saved.includeJson : true,
    includeCss: typeof saved.includeCss === "boolean" ? saved.includeCss : true,
    includeVendor: typeof saved.includeVendor === "boolean" ? saved.includeVendor : false,
    includeLocale: typeof saved.includeLocale === "boolean" ? saved.includeLocale : false,
    riskyOnly: typeof saved.riskyOnly === "boolean" ? saved.riskyOnly : false,
  };
}

function loadInitialExportOptions() {
  const saved = storageGetJson(EXPORT_OPTIONS_STORAGE_KEY, null);
  return sanitizeExportOptions(saved, DEFAULT_EXPORT_OPTIONS);
}

const UNSAFE_PKG_KEYS = new Set(["__proto__", "prototype", "constructor"]);

function sanitizeBookmarkTag(tag) {
  if (tag === "benign" || tag === "todo") return tag;
  return "suspicious";
}

function sanitizeBookmarkNote(note) {
  return String(note ?? "")
    .replace(/\r\n?/g, "\n")
    .trim()
    .slice(0, MAX_NOTE_CHARS);
}

function sanitizeBookmarkSnippet(snippet) {
  return String(snippet ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_SNIPPET_CHARS);
}

function sortBookmarks(items) {
  return [...items].sort(
    (a, b) => a.file.localeCompare(b.file) || a.line - b.line
  );
}

function normalizeBookmarkRecord(raw, fallbackIdx = 0) {
  if (!raw || typeof raw !== "object") return null;
  const file = typeof raw.file === "string" ? raw.file.trim() : "";
  if (!file) return null;
  const line = normalizeSafeLine(raw.line);
  const createdAt = Number.isFinite(Number(raw.createdAt))
    ? Math.trunc(Number(raw.createdAt))
    : Date.now();
  const id =
    typeof raw.id === "string" && raw.id.length > 0
      ? raw.id
      : `bm_${createdAt}_${fallbackIdx}`;

  return {
    id,
    file,
    line,
    tag: sanitizeBookmarkTag(raw.tag),
    note: sanitizeBookmarkNote(raw.note),
    snippet: sanitizeBookmarkSnippet(raw.snippet),
    createdAt,
  };
}

function loadReviewNotesStore() {
  const saved = storageGetJson(REVIEW_NOTES_STORAGE_KEY, null);
  const byPkg = {};
  if (
    !saved ||
    typeof saved !== "object" ||
    !saved.byPkg ||
    typeof saved.byPkg !== "object"
  ) {
    return { byPkg };
  }

  for (const key of Object.keys(saved.byPkg)) {
    if (!key || UNSAFE_PKG_KEYS.has(key)) continue;
    const entry = saved.byPkg[key];
    if (!entry || typeof entry !== "object" || !Array.isArray(entry.items)) {
      continue;
    }

    const dedupedByLoc = new Map();
    for (let i = 0; i < entry.items.length; i++) {
      const norm = normalizeBookmarkRecord(entry.items[i], i);
      if (!norm) continue;
      dedupedByLoc.set(`${norm.file}:${norm.line}`, norm);
      if (dedupedByLoc.size >= MAX_BOOKMARKS_PER_PKG) break;
    }

    if (dedupedByLoc.size === 0) continue;
    const updatedAt = Number.isFinite(Number(entry.updatedAt))
      ? Math.trunc(Number(entry.updatedAt))
      : Date.now();
    byPkg[key] = {
      updatedAt,
      items: sortBookmarks([...dedupedByLoc.values()]),
    };
  }

  return { byPkg };
}

function pruneAndPersistReviewNotes(byPkg) {
  const entries = [];
  for (const key of Object.keys(byPkg)) {
    if (!key || UNSAFE_PKG_KEYS.has(key)) continue;
    const rec = byPkg[key];
    if (!rec || !Array.isArray(rec.items) || rec.items.length === 0) continue;
    entries.push([
      key,
      {
        updatedAt: Number.isFinite(Number(rec.updatedAt))
          ? Math.trunc(Number(rec.updatedAt))
          : Date.now(),
        items: sortBookmarks(rec.items).slice(0, MAX_BOOKMARKS_PER_PKG),
      },
    ]);
  }

  entries.sort((a, b) => b[1].updatedAt - a[1].updatedAt);
  const kept = entries.slice(0, MAX_BOOKMARK_PACKAGES);
  const pruned = {};
  for (const [key, rec] of kept) {
    pruned[key] = rec;
  }

  if (kept.length === 0) {
    storageRemove(REVIEW_NOTES_STORAGE_KEY);
  } else {
    storageSetJson(REVIEW_NOTES_STORAGE_KEY, { byPkg: pruned });
  }

  return {
    byPkg: pruned,
    packageCount: kept.length,
  };
}

function hydrateBookmarksForPackage(sha256) {
  const { byPkg } = loadReviewNotesStore();
  const packageCount = Object.keys(byPkg).length;
  if (!sha256 || UNSAFE_PKG_KEYS.has(sha256) || !Object.hasOwn(byPkg, sha256)) {
    return { activeBookmarks: [], savedBookmarkPackageCount: packageCount };
  }
  return {
    activeBookmarks: [...byPkg[sha256].items],
    savedBookmarkPackageCount: packageCount,
  };
}

function loadInitialSavedBookmarkPackageCount() {
  return Object.keys(loadReviewNotesStore().byPkg).length;
}

function nextReviewNotesTimestamp(byPkg) {
  const latestTimestamp = Object.values(byPkg).reduce((latest, entry) => {
    const updatedAt = Number(entry?.updatedAt);
    return Number.isFinite(updatedAt) ? Math.max(latest, updatedAt) : latest;
  }, 0);
  return Math.max(Date.now(), latestTimestamp + 1);
}

function computeTokenStats(report, selectedPaths, activeBookmarks, exportOptions) {
  if (!report) return EMPTY_TOKEN_STATS;
  return estimateSelectedTokens(report, selectedPaths, {
    bookmarks: activeBookmarks,
    includeAnalystNotes: exportOptions?.includeAnalystNotes !== false,
  });
}

function pickInitialActivePath(files) {
  if (!Array.isArray(files) || files.length === 0) return null;
  const manifest = files.find((f) => !f.isBinary && f.path === "manifest.json");
  if (manifest) return manifest.path;
  const firstCore = files.find((f) => !f.isBinary && f.priorityGroup === "core_scripts");
  if (firstCore) return firstCore.path;
  const firstText = files.find((f) => !f.isBinary);
  if (firstText) return firstText.path;
  return files[0].path;
}

function buildRiskyPathSet(report) {
  const risky = new Set();
  if (!report) return risky;
  for (const flow of report.flows ?? []) {
    if (flow.sender?.file) risky.add(flow.sender.file);
    if (flow.receiver?.file) risky.add(flow.receiver.file);
  }
  for (const chain of report.flowChains ?? []) {
    if (chain.hop1?.sender?.file) risky.add(chain.hop1.sender.file);
    if (chain.hop1?.receiver?.file) risky.add(chain.hop1.receiver.file);
    if (chain.hop2?.receiver?.file) risky.add(chain.hop2.receiver.file);
  }
  for (const finding of report.findings ?? []) {
    if (finding.file) risky.add(finding.file);
  }
  for (const file of report.files ?? []) {
    if (
      !file.isBinary &&
      ((file.sinks?.length ?? 0) > 0 ||
        file.hasTrojanApi ||
        file.isObfuscated ||
        file.highEntropy)
    ) {
      risky.add(file.path);
    }
  }
  return risky;
}

function computeSelectionForRules(report, rules, ignoreGlobsText) {
  const next = new Set();
  if (!report || !Array.isArray(report.files)) return next;

  const compiledGlobs = parseIgnoreGlobs(ignoreGlobsText);
  const dnrRuleSet = new Set(report.metadata?.dnrRulePaths ?? []);
  const riskySet = rules.riskyOnly ? buildRiskyPathSet(report) : null;
  const maxBytes = rules.maxKb > 0 ? rules.maxKb * 1024 : 0;

  for (const file of report.files) {
    if (file.isBinary) continue;

    if (file.path === "manifest.json") {
      next.add(file.path);
      continue;
    }

    const globIgnored = matchesIgnoreGlobs(file.path, compiledGlobs);
    if (globIgnored) continue;

    if (file.isMeta) continue;
    if (file.isVendor && !file.isManifestEntrypoint && !rules.includeVendor) continue;
    if (file.isLocale && !rules.includeLocale) continue;

    const isDnr = dnrRuleSet.has(file.path);

    if (JS_EXT_RE.test(file.path)) {
      if (!rules.includeJs) continue;
    } else if (HTML_EXT_RE.test(file.path)) {
      if (!rules.includeHtml) continue;
    } else if (JSON_EXT_RE.test(file.path)) {
      if (!rules.includeJson) continue;
    } else if (CSS_EXT_RE.test(file.path)) {
      if (!rules.includeCss) continue;
    } else if (!isDnr) {
      if (file.priorityGroup !== "pages_styles" && file.priorityGroup !== "manifest_dnr") {
        continue;
      }
    }

    if (maxBytes > 0 && file.bytes > maxBytes) continue;
    if (riskySet && !isDnr && !riskySet.has(file.path)) continue;

    next.add(file.path);
  }

  return next;
}

function computeCoreCustomSelection(report, ignoreGlobsText) {
  return computeSelectionForRules(report, DEFAULT_SELECTION_RULES, ignoreGlobsText);
}

function applyFileUpdatedDelta(report, delta) {
  const contextUpdates = new Map(delta.updatedContextsByPath ?? []);
  const nextFiles = report.files.map((file) => {
    if (file.path === delta.path && delta.updatedFile) {
      const updated = { ...delta.updatedFile };
      if (contextUpdates.has(file.path)) {
        updated.contexts = [...contextUpdates.get(file.path)];
      }
      return updated;
    }
    if (contextUpdates.has(file.path)) {
      return {
        ...file,
        contexts: [...contextUpdates.get(file.path)],
      };
    }
    return file;
  });

  const nextMetadata = {
    ...report.metadata,
    ...(delta.manifestEntrypoints
      ? { manifestEntrypoints: delta.manifestEntrypoints }
      : {}),
    ...(delta.permissionUsage
      ? { permissionUsage: delta.permissionUsage }
      : {}),
  };

  return {
    ...report,
    metadata: nextMetadata,
    files: nextFiles,
    endpoints: delta.endpoints ?? report.endpoints,
    flows: delta.flows ?? report.flows,
    flowChains: delta.flowChains ?? report.flowChains ?? [],
    findings: delta.findings ?? report.findings,
    urls: delta.urls ?? report.urls,
    cssUrls: delta.cssUrls ?? report.cssUrls,
    stats: delta.stats ?? report.stats,
  };
}

export const useWorkbenchStore = create((set, get) => ({
  report: null,
  runtime: null,
  isAnalyzing: false,
  progress: null,
  error: null,
  selectedPaths: new Set(),
  tokenStats: EMPTY_TOKEN_STATS,
  activePath: null,
  activeViewMode: "canonical", // "canonical" | "raw"
  busyFilePath: null,
  fileActionNotice: null,
  wordWrap: loadInitialWordWrap(),
  jumpTarget: null,
  jumpBackStack: [],
  fileHashesByPath: {},
  jumpForwardStack: [],
  rightTab: "flows", // "flows" | "findings" | "urls" | "search"
  flowsThisFileOnly: false,
  fileFilter: "",
  contextFilter: "ALL",
  includedOnly: false,
  ignoreGlobs: loadInitialIgnoreGlobs(),
  selectionRules: loadInitialSelectionRules(),
  exportOptions: loadInitialExportOptions(),
  urlWatchlist: loadInitialDomainList(URL_WATCHLIST_STORAGE_KEY),
  urlWhitelist: loadInitialDomainList(URL_WHITELIST_STORAGE_KEY),
  hideSafeUrls: loadInitialHideSafeUrls(),
  activePermissionAudit: null,
  leftPaneWidth: loadInitialLeftPaneWidth(),
  rightPaneWidth: loadInitialRightPaneWidth(),
  theme: loadInitialTheme(),
  explorerCollapsed: loadInitialExplorerCollapsed(),
  triageCollapsed: loadInitialTriageCollapsed(),
  codeFocusMode: false,
  preFocusPaneState: null,
  editorIndentSize: loadInitialEditorIndentSize(),
  editorFontSize: loadInitialEditorFontSize(),
  openTabs: [],
  focusedPane: "editor", // "explorer" | "editor" | "triage"
  shortcutsModalOpen: false,
  activeBookmarks: [],
  savedBookmarkPackageCount: loadInitialSavedBookmarkPackageCount(),
  paletteMode: null, // null | "files" | "symbols"
  globalSearchQuery: "",
  globalSearchOptions: { ...DEFAULT_GLOBAL_SEARCH_OPTIONS },
  globalSearchResults: null,
  isSearching: false,
  globalSearchError: null,

  analyzeFile: async (file) => {
    if (!file) return;
    if (get().isAnalyzing) return;

    const runId = ++activeRunCounter;
    searchRunCounter += 1;
    const ignoreGlobs = get().ignoreGlobs;

    set({
      isAnalyzing: true,
      busyFilePath: null,
      fileActionNotice: null,
      error: null,
      isSearching: false,
      activePermissionAudit: null,
      globalSearchQuery: "",
      globalSearchResults: null,
      globalSearchError: null,
      activeBookmarks: [],
      paletteMode: null,
      openTabs: [],
      jumpBackStack: [],
      fileHashesByPath: {},
      jumpForwardStack: [],
      progress: {
        stage: "read",
        percent: 4,
        detail: `Reading ${file.name}...`,
      },
    });

    try {
      const buffer = await file.arrayBuffer();
      if (runId !== activeRunCounter) return;

      const { report, runtime } = await analyzePackage(buffer, {
        fileName: file.name,
        ignoreGlobs,
        onProgress: (progress) => {
          if (runId !== activeRunCounter) return;
          set({ progress });
        },
      });

      if (runId !== activeRunCounter) return;

      const selectedPaths = computeCoreCustomSelection(report, ignoreGlobs);
      const { activeBookmarks, savedBookmarkPackageCount } =
        hydrateBookmarksForPackage(report.metadata?.sha256);
      const tokenStats = computeTokenStats(
        report,
        selectedPaths,
        activeBookmarks,
        get().exportOptions
      );
      const activePath = pickInitialActivePath(report.files);
      const defaultTab =
        report.flows.length > 0 || (report.flowChains?.length ?? 0) > 0
          ? "flows"
          : report.findings.length > 0
            ? "findings"
            : "urls";

      set({
        report,
        runtime,
        isAnalyzing: false,
        progress: null,
        error: null,
        selectedPaths,
        tokenStats,
        activeBookmarks,
        savedBookmarkPackageCount,
        paletteMode: null,
        activePath,
        openTabs: activePath ? [{ path: activePath, pinned: false }] : [],
        activeViewMode: "canonical",
        busyFilePath: null,
        fileActionNotice: null,
        jumpTarget: null,
        jumpBackStack: [],
        fileHashesByPath: {},
        jumpForwardStack: [],
        rightTab: defaultTab,
        flowsThisFileOnly: false,
        fileFilter: "",
        contextFilter: "ALL",
        includedOnly: false,
        selectionRules: { ...DEFAULT_SELECTION_RULES },
        activePermissionAudit: null,
        globalSearchQuery: "",
        globalSearchResults: null,
        isSearching: false,
        globalSearchError: null,
      });
    } catch (err) {
      if (runId !== activeRunCounter) return;
      set({
        isAnalyzing: false,
        progress: null,
        busyFilePath: null,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  },

  analyzeFolderFiles: async (entries, folderName = "unpacked-extension") => {
    if (!Array.isArray(entries) || entries.length === 0) return;
    if (get().isAnalyzing) return;

    const runId = ++activeRunCounter;
    searchRunCounter += 1;
    const ignoreGlobs = get().ignoreGlobs;

    set({
      isAnalyzing: true,
      busyFilePath: null,
      fileActionNotice: null,
      error: null,
      isSearching: false,
      activePermissionAudit: null,
      globalSearchQuery: "",
      globalSearchResults: null,
      globalSearchError: null,
      activeBookmarks: [],
      paletteMode: null,
      openTabs: [],
      jumpBackStack: [],
      fileHashesByPath: {},
      jumpForwardStack: [],
      progress: {
        stage: "read",
        percent: 8,
        detail: `Preparing ${entries.length} files from ${folderName}...`,
      },
    });

    try {
      const { report, runtime } = await analyzeFolder(entries, {
        folderName,
        ignoreGlobs,
        onProgress: (progress) => {
          if (runId !== activeRunCounter) return;
          set({ progress });
        },
      });

      if (runId !== activeRunCounter) return;

      const selectedPaths = computeCoreCustomSelection(report, ignoreGlobs);
      const { activeBookmarks, savedBookmarkPackageCount } =
        hydrateBookmarksForPackage(report.metadata?.sha256);
      const tokenStats = computeTokenStats(
        report,
        selectedPaths,
        activeBookmarks,
        get().exportOptions
      );
      const activePath = pickInitialActivePath(report.files);
      const defaultTab =
        report.flows.length > 0 || (report.flowChains?.length ?? 0) > 0
          ? "flows"
          : report.findings.length > 0
            ? "findings"
            : "urls";

      set({
        report,
        runtime,
        isAnalyzing: false,
        progress: null,
        error: null,
        selectedPaths,
        tokenStats,
        activeBookmarks,
        savedBookmarkPackageCount,
        paletteMode: null,
        activePath,
        openTabs: activePath ? [{ path: activePath, pinned: false }] : [],
        activeViewMode: "canonical",
        busyFilePath: null,
        fileActionNotice: null,
        jumpTarget: null,
        jumpBackStack: [],
        fileHashesByPath: {},
        jumpForwardStack: [],
        rightTab: defaultTab,
        flowsThisFileOnly: false,
        fileFilter: "",
        contextFilter: "ALL",
        includedOnly: false,
        selectionRules: { ...DEFAULT_SELECTION_RULES },
        activePermissionAudit: null,
        globalSearchQuery: "",
        globalSearchResults: null,
        isSearching: false,
        globalSearchError: null,
      });
    } catch (err) {
      if (runId !== activeRunCounter) return;
      set({
        isAnalyzing: false,
        progress: null,
        busyFilePath: null,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  },

  closeCurrentPackage: async () => {
    activeRunCounter += 1;
    searchRunCounter += 1;
    const { codeFocusMode, preFocusPaneState } = get();
    set({
      report: null,
      runtime: null,
      isAnalyzing: false,
      progress: null,
      error: null,
      selectedPaths: new Set(),
      tokenStats: EMPTY_TOKEN_STATS,
      activeBookmarks: [],
      paletteMode: null,
      activePath: null,
      openTabs: [],
      codeFocusMode: false,
      preFocusPaneState: null,
      ...(codeFocusMode
        ? {
            explorerCollapsed: preFocusPaneState?.explorerCollapsed ?? false,
            triageCollapsed: preFocusPaneState?.triageCollapsed ?? false,
          }
        : {}),
      activeViewMode: "canonical",
      busyFilePath: null,
      fileActionNotice: null,
      jumpTarget: null,
      jumpBackStack: [],
      fileHashesByPath: {},
      jumpForwardStack: [],
      rightTab: "flows",
      flowsThisFileOnly: false,
      fileFilter: "",
      contextFilter: "ALL",
      includedOnly: false,
      activePermissionAudit: null,
      globalSearchQuery: "",
      globalSearchResults: null,
      isSearching: false,
      globalSearchError: null,
    });
    await closePackage();
  },

  setError: (message) =>
    set({
      error: message ? String(message) : null,
      isAnalyzing: false,
      progress: null,
      busyFilePath: null,
    }),

  clearError: () => set({ error: null }),

  clearFileActionNotice: () => set({ fileActionNotice: null }),

  setActivePath: (path) => {
    const { report, openTabs } = get();
    if (!report) return;
    const exists = report.files.some((f) => f.path === path);
    if (!exists) return;
    set({
      activePath: path,
      openTabs: ensureTabOpen(openTabs, path, path),
      activeViewMode: "canonical",
      jumpTarget: null,
      fileActionNotice: null,
    });
  },

  setActiveViewMode: (mode) => {
    const { report, activePath } = get();
    if (!report || !activePath) return;

    if (mode !== "raw") {
      set({ activeViewMode: "canonical" });
      return;
    }

    const activeFile = report.files.find((f) => f.path === activePath);
    if (
      activeFile &&
      !activeFile.isBinary &&
      activeFile.rawContent !== null &&
      activeFile.rawContent !== undefined &&
      activeFile.rawContent !== activeFile.content
    ) {
      set({ activeViewMode: "raw", jumpTarget: null });
    }
  },

  setWordWrap: (enabled) => {
    const next = Boolean(enabled);
    storageSet(WORD_WRAP_STORAGE_KEY, next ? "true" : "false");
    set({ wordWrap: next });
  },

  toggleWordWrap: () => {
    const next = !get().wordWrap;
    storageSet(WORD_WRAP_STORAGE_KEY, next ? "true" : "false");
    set({ wordWrap: next });
  },

  setLeftPaneWidth: (px) => {
    const clamped = clampNumber(
      px,
      PANE_WIDTH_LIMITS.LEFT_MIN,
      PANE_WIDTH_LIMITS.LEFT_MAX,
      PANE_WIDTH_LIMITS.LEFT_DEFAULT
    );
    storageSet(LEFT_PANE_WIDTH_KEY, String(clamped));
    set({ leftPaneWidth: clamped });
  },

  setRightPaneWidth: (px) => {
    const clamped = clampNumber(
      px,
      PANE_WIDTH_LIMITS.RIGHT_MIN,
      PANE_WIDTH_LIMITS.RIGHT_MAX,
      PANE_WIDTH_LIMITS.RIGHT_DEFAULT
    );
    storageSet(RIGHT_PANE_WIDTH_KEY, String(clamped));
    set({ rightPaneWidth: clamped });
  },

  resetPaneWidths: () => {
    storageSet(LEFT_PANE_WIDTH_KEY, String(PANE_WIDTH_LIMITS.LEFT_DEFAULT));
    storageSet(RIGHT_PANE_WIDTH_KEY, String(PANE_WIDTH_LIMITS.RIGHT_DEFAULT));
    set({
      leftPaneWidth: PANE_WIDTH_LIMITS.LEFT_DEFAULT,
      rightPaneWidth: PANE_WIDTH_LIMITS.RIGHT_DEFAULT,
    });
  },

  setTheme: (next) => {
    const normalized = next === "light" ? "light" : "dark";
    applyThemeToDocument(normalized);
    storageSet(THEME_STORAGE_KEY, normalized);
    set({ theme: normalized });
  },

  toggleTheme: () => {
    const next = get().theme === "light" ? "dark" : "light";
    get().setTheme(next);
  },

  setExplorerCollapsed: (collapsed) => {
    const next = Boolean(collapsed);
    storageSetJson(EXPLORER_COLLAPSED_KEY, next);
    set((state) => ({
      explorerCollapsed: next,
      ...(state.codeFocusMode
        ? { codeFocusMode: false, preFocusPaneState: null }
        : {}),
      focusedPane:
        next && state.focusedPane === "explorer" ? "editor" : state.focusedPane,
    }));
  },

  setTriageCollapsed: (collapsed) => {
    const next = Boolean(collapsed);
    storageSetJson(TRIAGE_COLLAPSED_KEY, next);
    set((state) => ({
      triageCollapsed: next,
      ...(state.codeFocusMode
        ? { codeFocusMode: false, preFocusPaneState: null }
        : {}),
      focusedPane:
        next && state.focusedPane === "triage" ? "editor" : state.focusedPane,
    }));
  },

  toggleExplorerCollapsed: () => {
    get().setExplorerCollapsed(!get().explorerCollapsed);
  },

  toggleTriageCollapsed: () => {
    get().setTriageCollapsed(!get().triageCollapsed);
  },

  toggleCodeFocusMode: () => {
    const { codeFocusMode, explorerCollapsed, triageCollapsed, preFocusPaneState } =
      get();
    if (!codeFocusMode) {
      set({
        codeFocusMode: true,
        preFocusPaneState: { explorerCollapsed, triageCollapsed },
        explorerCollapsed: true,
        triageCollapsed: true,
        focusedPane: "editor",
      });
      return;
    }

    set({
      codeFocusMode: false,
      explorerCollapsed: preFocusPaneState?.explorerCollapsed ?? false,
      triageCollapsed: preFocusPaneState?.triageCollapsed ?? false,
      preFocusPaneState: null,
    });
  },

  cycleEditorIndentSize: () => {
    const next = get().editorIndentSize === 2 ? 4 : 2;
    storageSet(EDITOR_INDENT_STORAGE_KEY, String(next));
    set({ editorIndentSize: next });
  },

  cycleEditorFontSize: () => {
    const current = get().editorFontSize;
    const next = current === 12 ? 13 : current === 13 ? 14 : 12;
    storageSet(EDITOR_FONT_SIZE_STORAGE_KEY, String(next));
    set({ editorFontSize: next });
  },

  closeTab: (path) => {
    const { openTabs, activePath } = get();
    const idx = openTabs.findIndex((t) => t.path === path);
    if (idx === -1) return;

    const nextTabs = openTabs.filter((t) => t.path !== path);
    if (activePath !== path) {
      set({ openTabs: nextTabs });
      return;
    }

    const nextActive =
      nextTabs.length === 0
        ? null
        : nextTabs[Math.min(idx, nextTabs.length - 1)].path;

    set({
      openTabs: nextTabs,
      activePath: nextActive,
      activeViewMode: "canonical",
      jumpTarget: null,
      fileActionNotice: null,
    });
  },

  closeOtherTabs: (keepPath) => {
    const { openTabs, activePath } = get();
    if (openTabs.length === 0) return;

    const nextTabs = orderTabsPinnedFirst(
      openTabs.filter((t) => t.path === keepPath || t.pinned)
    );

    const activeStillOpen = nextTabs.some((t) => t.path === activePath);
    if (activeStillOpen) {
      set({ openTabs: nextTabs });
      return;
    }

    const keepStillOpen = nextTabs.some((t) => t.path === keepPath);
    const nextActive = keepStillOpen
      ? keepPath
      : (nextTabs[0]?.path ?? null);

    set({
      openTabs: nextTabs,
      activePath: nextActive,
      activeViewMode: "canonical",
      jumpTarget: null,
      fileActionNotice: null,
    });
  },

  togglePinTab: (path) => {
    const { openTabs } = get();
    if (!openTabs.some((t) => t.path === path)) return;

    const toggled = openTabs.map((t) =>
      t.path === path ? { ...t, pinned: !t.pinned } : t
    );
    set({ openTabs: orderTabsPinnedFirst(toggled) });
  },

  setFocusedPane: (pane) => {
    if (pane !== "explorer" && pane !== "editor" && pane !== "triage") return;
    if (get().focusedPane === pane) return;
    set({ focusedPane: pane });
  },

  setShortcutsModalOpen: (open) => {
    set({ shortcutsModalOpen: Boolean(open) });
  },

  toggleShortcutsModal: () => {
    set((s) => ({ shortcutsModalOpen: !s.shortcutsModalOpen }));
  },

  openPalette: (mode = "files") => {
    if (!get().report) return;
    const normalized = mode === "symbols" ? "symbols" : "files";
    set({ paletteMode: normalized });
  },

  closePalette: () => {
    if (get().paletteMode !== null) {
      set({ paletteMode: null });
    }
  },

  upsertBookmark: ({
    file,
    line,
    tag = "suspicious",
    note = "",
    snippet = "",
  } = {}) => {
    const { report, selectedPaths, exportOptions } = get();
    const sha256 = report?.metadata?.sha256;
    const cleanFile = typeof file === "string" ? file.trim() : "";
    if (!report || !sha256 || UNSAFE_PKG_KEYS.has(sha256) || !cleanFile) {
      return { ok: false, reason: "invalid_target" };
    }

    const safeLine = normalizeSafeLine(line);
    const cleanTag = sanitizeBookmarkTag(tag);
    const cleanNote = sanitizeBookmarkNote(note);
    const cleanSnippet = sanitizeBookmarkSnippet(snippet);

    const { byPkg } = loadReviewNotesStore();
    const existingItems = Object.hasOwn(byPkg, sha256)
      ? [...byPkg[sha256].items]
      : [];

    const existingIdx = existingItems.findIndex(
      (item) => item.file === cleanFile && item.line === safeLine
    );

    const now = Date.now();
    const updatedAt = nextReviewNotesTimestamp(byPkg);
    let savedBookmark;

    if (existingIdx !== -1) {
      const prev = existingItems[existingIdx];
      savedBookmark = {
        ...prev,
        tag: cleanTag,
        note: cleanNote,
        snippet: cleanSnippet || prev.snippet || "",
      };
      existingItems[existingIdx] = savedBookmark;
    } else {
      if (existingItems.length >= MAX_BOOKMARKS_PER_PKG) {
        return { ok: false, reason: "limit_reached" };
      }
      savedBookmark = {
        id: `bm_${now}_${Math.random().toString(36).slice(2, 8)}`,
        file: cleanFile,
        line: safeLine,
        tag: cleanTag,
        note: cleanNote,
        snippet: cleanSnippet,
        createdAt: now,
      };
      existingItems.push(savedBookmark);
    }

    const sortedItems = sortBookmarks(existingItems);
    byPkg[sha256] = {
      updatedAt,
      items: sortedItems,
    };

    const { packageCount } = pruneAndPersistReviewNotes(byPkg);
    const tokenStats = computeTokenStats(
      report,
      selectedPaths,
      sortedItems,
      exportOptions
    );

    set({
      activeBookmarks: sortedItems,
      savedBookmarkPackageCount: packageCount,
      tokenStats,
    });

    return { ok: true, bookmark: savedBookmark };
  },

  removeBookmark: (id) => {
    const { report, selectedPaths, exportOptions } = get();
    const sha256 = report?.metadata?.sha256;
    if (!report || !sha256 || UNSAFE_PKG_KEYS.has(sha256) || !id) return;

    const { byPkg } = loadReviewNotesStore();
    if (!Object.hasOwn(byPkg, sha256)) return;

    const remaining = byPkg[sha256].items.filter((item) => item.id !== id);
    if (remaining.length === 0) {
      delete byPkg[sha256];
    } else {
      byPkg[sha256] = {
        updatedAt: nextReviewNotesTimestamp(byPkg),
        items: sortBookmarks(remaining),
      };
    }

    const { packageCount } = pruneAndPersistReviewNotes(byPkg);
    const nextActive = Object.hasOwn(byPkg, sha256) ? byPkg[sha256].items : [];
    const tokenStats = computeTokenStats(
      report,
      selectedPaths,
      nextActive,
      exportOptions
    );

    set({
      activeBookmarks: nextActive,
      savedBookmarkPackageCount: packageCount,
      tokenStats,
    });
  },

  clearCurrentPackageBookmarks: () => {
    const { report, selectedPaths, exportOptions } = get();
    const sha256 = report?.metadata?.sha256;
    if (!report || !sha256 || UNSAFE_PKG_KEYS.has(sha256)) return;

    const { byPkg } = loadReviewNotesStore();
    delete byPkg[sha256];
    const { packageCount } = pruneAndPersistReviewNotes(byPkg);
    const tokenStats = computeTokenStats(report, selectedPaths, [], exportOptions);

    set({
      activeBookmarks: [],
      savedBookmarkPackageCount: packageCount,
      tokenStats,
    });
  },

  clearAllSavedBookmarks: () => {
    const { report, selectedPaths, exportOptions } = get();
    storageRemove(REVIEW_NOTES_STORAGE_KEY);
    set({
      activeBookmarks: [],
      savedBookmarkPackageCount: 0,
      ...(report
        ? {
            tokenStats: computeTokenStats(
              report,
              selectedPaths,
              [],
              exportOptions
            ),
          }
        : {}),
    });
  },

  pushJumpHistory: (fromPath, fromLine) => {
    if (!fromPath) return;
    const { jumpBackStack } = get();
    const nextBack = appendHistoryEntry(jumpBackStack, fromPath, fromLine);
    set({
      jumpBackStack: nextBack,
      jumpForwardStack: [],
    });
  },

  navigateJumpBack: (currentPath, currentLine) => {
    const {
      report,
      jumpBackStack,
      jumpForwardStack,
      activePath,
      jumpTarget,
      openTabs,
    } = get();
    if (!report || jumpBackStack.length === 0) return;

    const existingPaths = new Set(report.files.map((f) => f.path));
    const nextBack = [...jumpBackStack];
    let target = null;
    while (nextBack.length > 0) {
      const candidate = nextBack.pop();
      if (candidate && existingPaths.has(candidate.path)) {
        target = candidate;
        break;
      }
    }

    if (!target) {
      set({ jumpBackStack: [] });
      return;
    }

    const originPath = currentPath || activePath;
    const originLine = normalizeSafeLine(
      currentLine ?? (jumpTarget?.path === originPath ? jumpTarget.line : 1)
    );
    const shouldPushForward =
      Boolean(originPath) &&
      existingPaths.has(originPath) &&
      (originPath !== target.path || originLine !== target.line);

    const nextForward = shouldPushForward
      ? appendHistoryEntry(jumpForwardStack, originPath, originLine)
      : jumpForwardStack;

    const nonce = ++jumpNonceCounter;
    set({
      jumpBackStack: nextBack,
      jumpForwardStack: nextForward,
      activePath: target.path,
      openTabs: ensureTabOpen(openTabs, target.path, target.path),
      activeViewMode: "canonical",
      fileActionNotice: null,
      jumpTarget: {
        path: target.path,
        line: target.line,
        nonce,
      },
    });
  },

  navigateJumpForward: (currentPath, currentLine) => {
    const {
      report,
      jumpBackStack,
      jumpForwardStack,
      activePath,
      jumpTarget,
      openTabs,
    } = get();
    if (!report || jumpForwardStack.length === 0) return;

    const existingPaths = new Set(report.files.map((f) => f.path));
    const nextForward = [...jumpForwardStack];
    let target = null;
    while (nextForward.length > 0) {
      const candidate = nextForward.pop();
      if (candidate && existingPaths.has(candidate.path)) {
        target = candidate;
        break;
      }
    }

    if (!target) {
      set({ jumpForwardStack: [] });
      return;
    }

    const originPath = currentPath || activePath;
    const originLine = normalizeSafeLine(
      currentLine ?? (jumpTarget?.path === originPath ? jumpTarget.line : 1)
    );
    const shouldPushBack =
      Boolean(originPath) &&
      existingPaths.has(originPath) &&
      (originPath !== target.path || originLine !== target.line);

    const nextBack = shouldPushBack
      ? appendHistoryEntry(jumpBackStack, originPath, originLine)
      : jumpBackStack;

    const nonce = ++jumpNonceCounter;
    set({
      jumpBackStack: nextBack,
      jumpForwardStack: nextForward,
      activePath: target.path,
      openTabs: ensureTabOpen(openTabs, target.path, target.path),
      activeViewMode: "canonical",
      fileActionNotice: null,
      jumpTarget: {
        path: target.path,
        line: target.line,
        nonce,
      },
    });
  },

  jumpToLocation: (path, line, origin = null) => {
    const {
      report,
      activePath,
      jumpTarget,
      jumpBackStack,
      jumpForwardStack,
      openTabs,
    } = get();
    if (!report) return;
    const targetFile = report.files.find((f) => f.path === path);
    if (!targetFile) return;

    const safeLine = normalizeSafeLine(line);
    const nonce = ++jumpNonceCounter;

    const originPath = origin && origin.path ? origin.path : activePath;
    const originLine =
      origin && origin.path
        ? normalizeSafeLine(origin.line)
        : normalizeSafeLine(jumpTarget?.path === activePath ? jumpTarget.line : 1);

    const shouldRecordOrigin =
      Boolean(originPath) && (originPath !== path || originLine !== safeLine);

    const nextBack = shouldRecordOrigin
      ? appendHistoryEntry(jumpBackStack, originPath, originLine)
      : jumpBackStack;
    const nextForward = shouldRecordOrigin ? [] : jumpForwardStack;

    set({
      activePath: path,
      openTabs: ensureTabOpen(openTabs, path, path),
      activeViewMode: "canonical",
      fileActionNotice: null,
      jumpBackStack: nextBack,
      jumpForwardStack: nextForward,
      jumpTarget: {
        path,
        line: safeLine,
        nonce,
      },
    });
  },

  fetchFileSymbols: async (path) => {
    if (!path || !get().report) return null;
    const pkgRunId = activeRunCounter;
    try {
      const response = await indexFileSymbolsInPackage(path);
      if (pkgRunId !== activeRunCounter || !get().report) return null;
      return response?.result ?? null;
    } catch (err) {
      if (pkgRunId === activeRunCounter && get().report) {
        set({
          error: `Symbol indexing failed: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      return null;
    }
  },

  fetchBinaryPreview: async (path) => {
    if (!path || !get().report) {
      return { ok: false, mime: null, buffer: null, reason: "unavailable" };
    }

    const runId = activeRunCounter;
    try {
      const res = await getBinaryPreviewInPackage(path);
      if (runId !== activeRunCounter) {
        return { ok: false, mime: null, buffer: null, reason: "stale" };
      }
      return {
        ok: Boolean(res.ok),
        mime: res.mime ?? null,
        buffer: res.buffer ?? null,
        reason: res.reason ?? null,
      };
    } catch {
      return { ok: false, mime: null, buffer: null, reason: "error" };
    }
  },

  computeFileSha256: async (path) => {
    const { report, fileHashesByPath } = get();
    if (!path || !report) {
      return { ok: false, sha256: null, reason: "uninflated" };
    }

    if (typeof fileHashesByPath[path] === "string" && fileHashesByPath[path].length > 0) {
      return { ok: true, sha256: fileHashesByPath[path], reason: null };
    }

    const existing = report.files?.find((f) => f.path === path);
    if (existing && typeof existing.sha256 === "string" && existing.sha256.length > 0) {
      return { ok: true, sha256: existing.sha256, reason: null };
    }

    const runId = activeRunCounter;
    try {
      const res = await hashFileInPackage(path);
      if (runId !== activeRunCounter) {
        return { ok: false, sha256: null, reason: "stale" };
      }

      if (res.ok && typeof res.sha256 === "string" && res.sha256.length > 0) {
        set((state) => {
          if (!state.report || runId !== activeRunCounter) return state;
          if (state.fileHashesByPath[path] === res.sha256) return state;
          return {
            fileHashesByPath: {
              ...state.fileHashesByPath,
              [path]: res.sha256,
            },
          };
        });
      }

      return {
        ok: Boolean(res.ok),
        sha256: res.sha256 ?? null,
        reason: res.reason ?? null,
      };
    } catch {
      return { ok: false, sha256: null, reason: "error" };
    }
  },

  normalizeActiveFile: async (mode = "auto") => {
    const { report, activePath, isAnalyzing, busyFilePath } = get();
    if (!report || !activePath || isAnalyzing || busyFilePath) return;

    const targetPath = activePath;
    const runId = activeRunCounter;

    set({
      busyFilePath: targetPath,
      fileActionNotice: null,
      error: null,
    });

    try {
      const delta = await normalizeFileInPackage(targetPath, { mode });
      if (runId !== activeRunCounter) return;

      const currentState = get();
      if (!currentState.report) {
        set({ busyFilePath: null });
        return;
      }

      const updatedReport = applyFileUpdatedDelta(currentState.report, delta);
      const tokenStats = computeTokenStats(
        updatedReport,
        currentState.selectedPaths,
        currentState.activeBookmarks,
        currentState.exportOptions
      );

      set({
        report: updatedReport,
        tokenStats,
        busyFilePath: null,
        activeViewMode: "canonical",
        jumpTarget: null,
        fileActionNotice: delta.warning || null,
      });
    } catch (err) {
      if (runId !== activeRunCounter) return;
      set({
        busyFilePath: null,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  },

  forceScanActiveFile: async (formatFirst = true) => {
    const { report, activePath, isAnalyzing, busyFilePath } = get();
    if (!report || !activePath || isAnalyzing || busyFilePath) return;

    const targetPath = activePath;
    const runId = activeRunCounter;

    set({
      busyFilePath: targetPath,
      fileActionNotice: null,
      error: null,
    });

    try {
      const delta = await forceScanFileInPackage(targetPath, { formatFirst });
      if (runId !== activeRunCounter) return;

      const currentState = get();
      if (!currentState.report) {
        set({ busyFilePath: null });
        return;
      }

      const updatedReport = applyFileUpdatedDelta(currentState.report, delta);
      const tokenStats = computeTokenStats(
        updatedReport,
        currentState.selectedPaths,
        currentState.activeBookmarks,
        currentState.exportOptions
      );

      set({
        report: updatedReport,
        tokenStats,
        busyFilePath: null,
        activeViewMode: "canonical",
        jumpTarget: null,
        fileActionNotice: delta.warning || null,
      });
    } catch (err) {
      if (runId !== activeRunCounter) return;
      set({
        busyFilePath: null,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  },

  setRightTab: (tab) => {
    if (tab === "flows" || tab === "findings" || tab === "urls" || tab === "search") {
      set({ rightTab: tab });
    }
  },

  setFlowsThisFileOnly: (value) => set({ flowsThisFileOnly: Boolean(value) }),

  toggleFlowsThisFileOnly: () =>
    set((s) => ({ flowsThisFileOnly: !s.flowsThisFileOnly })),

  // URL Watchlist / Whitelist & Hide Safe Actions
  addWatchlistRule: (rule) => {
    const norm = normalizeDomainRule(rule);
    if (!norm) return false;

    const { urlWatchlist, urlWhitelist } = get();
    const nextWatch = urlWatchlist.includes(norm)
      ? urlWatchlist
      : [...urlWatchlist, norm];
    const nextWhite = urlWhitelist.filter((item) => item !== norm);

    storageSetJson(URL_WATCHLIST_STORAGE_KEY, nextWatch);
    if (nextWhite.length !== urlWhitelist.length) {
      storageSetJson(URL_WHITELIST_STORAGE_KEY, nextWhite);
    }

    set({
      urlWatchlist: nextWatch,
      urlWhitelist: nextWhite,
    });
    return true;
  },

  removeWatchlistRule: (rule) => {
    const norm = normalizeDomainRule(rule);
    if (!norm) return;
    const nextWatch = get().urlWatchlist.filter((item) => item !== norm);
    storageSetJson(URL_WATCHLIST_STORAGE_KEY, nextWatch);
    set({ urlWatchlist: nextWatch });
  },

  addWhitelistRule: (rule) => {
    const norm = normalizeDomainRule(rule);
    if (!norm) return false;

    const { urlWatchlist, urlWhitelist } = get();
    const nextWhite = urlWhitelist.includes(norm)
      ? urlWhitelist
      : [...urlWhitelist, norm];
    const nextWatch = urlWatchlist.filter((item) => item !== norm);

    storageSetJson(URL_WHITELIST_STORAGE_KEY, nextWhite);
    if (nextWatch.length !== urlWatchlist.length) {
      storageSetJson(URL_WATCHLIST_STORAGE_KEY, nextWatch);
    }

    set({
      urlWatchlist: nextWatch,
      urlWhitelist: nextWhite,
    });
    return true;
  },

  removeWhitelistRule: (rule) => {
    const norm = normalizeDomainRule(rule);
    if (!norm) return;
    const nextWhite = get().urlWhitelist.filter((item) => item !== norm);
    storageSetJson(URL_WHITELIST_STORAGE_KEY, nextWhite);
    set({ urlWhitelist: nextWhite });
  },

  importDomainLists: (rawInput, mode = "merge", targetList = "watchlist") => {
    const parsed = parseDomainListInput(rawInput);
    const { urlWatchlist, urlWhitelist } = get();

    let nextWatch = [...urlWatchlist];
    let nextWhite = [...urlWhitelist];
    let addedCount = 0;

    if (parsed.format === "schema") {
      const incomingWatch = parsed.watchlist ?? [];
      const incomingWatchSet = new Set(incomingWatch);
      // Watchlist takes precedence over Whitelist on conflict within the same import
      const incomingWhite = (parsed.whitelist ?? []).filter((r) => !incomingWatchSet.has(r));

      if (mode === "replace") {
        nextWatch = incomingWatch;
        nextWhite = incomingWhite;
        addedCount = nextWatch.length + nextWhite.length;
      } else {
        const incomingWhiteSet = new Set(incomingWhite);
        const filteredPrevWatch = nextWatch.filter((r) => !incomingWhiteSet.has(r));
        const filteredPrevWhite = nextWhite.filter((r) => !incomingWatchSet.has(r));

        const mergedWatch = dedupeNormalizedRules([...filteredPrevWatch, ...incomingWatch]);
        const mergedWhite = dedupeNormalizedRules([...filteredPrevWhite, ...incomingWhite]);

        addedCount =
          Math.max(0, mergedWatch.length - filteredPrevWatch.length) +
          Math.max(0, mergedWhite.length - filteredPrevWhite.length);
        nextWatch = mergedWatch;
        nextWhite = mergedWhite;
      }
    } else {
      const incoming = parsed.items ?? [];
      const incomingSet = new Set(incoming);

      if (targetList === "whitelist") {
        if (mode === "replace") {
          nextWhite = incoming;
          nextWatch = nextWatch.filter((r) => !incomingSet.has(r));
          addedCount = nextWhite.length;
        } else {
          const prevLen = nextWhite.length;
          nextWhite = dedupeNormalizedRules([...nextWhite, ...incoming]);
          nextWatch = nextWatch.filter((r) => !incomingSet.has(r));
          addedCount = Math.max(0, nextWhite.length - prevLen);
        }
      } else {
        if (mode === "replace") {
          nextWatch = incoming;
          nextWhite = nextWhite.filter((r) => !incomingSet.has(r));
          addedCount = nextWatch.length;
        } else {
          const prevLen = nextWatch.length;
          nextWatch = dedupeNormalizedRules([...nextWatch, ...incoming]);
          nextWhite = nextWhite.filter((r) => !incomingSet.has(r));
          addedCount = Math.max(0, nextWatch.length - prevLen);
        }
      }
    }

    storageSetJson(URL_WATCHLIST_STORAGE_KEY, nextWatch);
    storageSetJson(URL_WHITELIST_STORAGE_KEY, nextWhite);
    set({
      urlWatchlist: nextWatch,
      urlWhitelist: nextWhite,
    });

    return {
      format: parsed.format,
      mode,
      addedCount,
      watchlistCount: nextWatch.length,
      whitelistCount: nextWhite.length,
    };
  },

  clearDomainList: (target = "watchlist") => {
    if (target === "whitelist") {
      storageSetJson(URL_WHITELIST_STORAGE_KEY, []);
      set({ urlWhitelist: [] });
    } else if (target === "both") {
      storageSetJson(URL_WATCHLIST_STORAGE_KEY, []);
      storageSetJson(URL_WHITELIST_STORAGE_KEY, []);
      set({ urlWatchlist: [], urlWhitelist: [] });
    } else {
      storageSetJson(URL_WATCHLIST_STORAGE_KEY, []);
      set({ urlWatchlist: [] });
    }
  },

  setHideSafeUrls: (value) => {
    const next = Boolean(value);
    storageSet(HIDE_SAFE_URLS_STORAGE_KEY, next ? "true" : "false");
    set({ hideSafeUrls: next });
  },

  toggleHideSafeUrls: () => {
    const next = !get().hideSafeUrls;
    storageSet(HIDE_SAFE_URLS_STORAGE_KEY, next ? "true" : "false");
    set({ hideSafeUrls: next });
  },

  // Permission Audit -> Worker Search Bridge
  auditPermission: async (permission, scope = "core") => {
    const state = get();
    if (!state.report || !permission) return;
    if (get().triageCollapsed) get().setTriageCollapsed(false);

    const rule = getPermissionRule(permission);
    const validScope = scope === "all" || scope === "selected" ? scope : "core";

    const auditInfo = {
      permission: rule.permission,
      regexPattern: rule.regexPattern,
      isImplicit: rule.isImplicit,
      implicitReason: rule.implicitReason,
      includesDnrStatic: rule.includesDnrStatic,
    };

    if (!rule.regexPattern) {
      searchRunCounter += 1;
      set({
        rightTab: "search",
        activePermissionAudit: auditInfo,
        globalSearchQuery: "",
        globalSearchResults: null,
        isSearching: false,
        globalSearchError: null,
      });
      return;
    }

    set({
      rightTab: "search",
      activePermissionAudit: auditInfo,
      globalSearchOptions: {
        isRegex: true,
        caseSensitive: true,
        wholeWord: false,
        scope: validScope,
      },
      globalSearchQuery: rule.regexPattern,
      globalSearchError: null,
    });

    await get().runGlobalSearch(rule.regexPattern);
  },

  clearPermissionAudit: () => set({ activePermissionAudit: null }),

  setGlobalSearchQuery: (query) =>
    set({
      globalSearchQuery: String(query ?? ""),
      globalSearchError: null,
      activePermissionAudit: null,
    }),

  setGlobalSearchOptions: (patch) => {
    const current = get().globalSearchOptions;
    const next = { ...current, ...patch };
    if (next.scope !== "all" && next.scope !== "selected" && next.scope !== "core") {
      next.scope = "all";
    }
    set({
      globalSearchOptions: {
        isRegex: Boolean(next.isRegex),
        caseSensitive: Boolean(next.caseSensitive),
        wholeWord: Boolean(next.wholeWord),
        scope: next.scope,
      },
      globalSearchError: null,
    });
  },

  runGlobalSearch: async (overrideQuery) => {
    const state = get();
    if (!state.report) return;

    const queryText =
      overrideQuery !== undefined ? String(overrideQuery) : state.globalSearchQuery;

    if (overrideQuery !== undefined) {
      set({ globalSearchQuery: queryText });
    }

    if (queryText.length === 0) {
      searchRunCounter += 1;
      set({
        globalSearchResults: null,
        isSearching: false,
        globalSearchError: null,
      });
      return;
    }

    const searchId = ++searchRunCounter;
    const pkgRunId = activeRunCounter;
    const opts = get().globalSearchOptions;

    set({
      isSearching: true,
      globalSearchError: null,
    });

    try {
      const { result } = await searchFilesInPackage({
        query: queryText,
        isRegex: opts.isRegex,
        caseSensitive: opts.caseSensitive,
        wholeWord: opts.wholeWord,
        scope: opts.scope,
        selectedPaths: opts.scope === "selected" ? get().selectedPaths : null,
      });

      if (searchId !== searchRunCounter || pkgRunId !== activeRunCounter) return;

      set({
        globalSearchResults: result,
        isSearching: false,
        globalSearchError: null,
      });
    } catch (err) {
      if (searchId !== searchRunCounter || pkgRunId !== activeRunCounter) return;
      set({
        globalSearchResults: null,
        isSearching: false,
        globalSearchError: err instanceof Error ? err.message : String(err),
      });
    }
  },

  clearGlobalSearch: () => {
    searchRunCounter += 1;
    set({
      globalSearchQuery: "",
      globalSearchResults: null,
      isSearching: false,
      globalSearchError: null,
      activePermissionAudit: null,
    });
  },

  setFileFilter: (value) => set({ fileFilter: String(value ?? "") }),

  setContextFilter: (ctx) => set({ contextFilter: String(ctx || "ALL") }),

  setIncludedOnly: (value) => set({ includedOnly: Boolean(value) }),

  setIgnoreGlobs: (value) => {
    const nextGlobs = String(value ?? "");
    storageSet(IGNORE_GLOBS_STORAGE_KEY, nextGlobs);

    const { report, selectionRules, activeBookmarks, exportOptions } = get();
    if (!report) {
      set({ ignoreGlobs: nextGlobs });
      return;
    }

    const compiled = parseIgnoreGlobs(nextGlobs);
    const dnrRuleSet = new Set(report.metadata?.dnrRulePaths ?? []);

    const updatedFiles = report.files.map((f) => {
      const nextIgnored =
        f.path !== "manifest.json" && matchesIgnoreGlobs(f.path, compiled);
      if (nextIgnored === f.isIgnoredByGlob) return f;

      const nextFile = {
        ...f,
        isIgnoredByGlob: nextIgnored,
        noiseReason: nextIgnored
          ? f.noiseReason || "custom-glob"
          : f.noiseReason === "custom-glob"
            ? null
            : f.noiseReason,
      };
      nextFile.priorityGroup = assignPriorityGroup(nextFile, dnrRuleSet);
      return nextFile;
    });

    const updatedReport = { ...report, files: updatedFiles };
    const nextSelected = computeSelectionForRules(
      updatedReport,
      selectionRules,
      nextGlobs
    );

    set({
      ignoreGlobs: nextGlobs,
      report: updatedReport,
      selectedPaths: nextSelected,
      tokenStats: computeTokenStats(
        updatedReport,
        nextSelected,
        activeBookmarks,
        exportOptions
      ),
    });
  },

  updateSelectionRules: (patch) => {
    const {
      report,
      selectionRules,
      ignoreGlobs,
      activeBookmarks,
      exportOptions,
    } = get();
    const nextRules = { ...selectionRules, ...patch };
    const parsedMax = Number(nextRules.maxKb);
    nextRules.maxKb =
      Number.isFinite(parsedMax) && parsedMax >= 0 ? Math.trunc(parsedMax) : 0;

    storageSetJson(SELECTION_RULES_STORAGE_KEY, nextRules);

    if (!report) {
      set({ selectionRules: nextRules });
      return;
    }

    const nextSelected = computeSelectionForRules(report, nextRules, ignoreGlobs);
    set({
      selectionRules: nextRules,
      selectedPaths: nextSelected,
      tokenStats: computeTokenStats(
        report,
        nextSelected,
        activeBookmarks,
        exportOptions
      ),
    });
  },

  updateExportOptions: (patch) => {
    const { report, selectedPaths, activeBookmarks, exportOptions } = get();
    const next = sanitizeExportOptions(patch, exportOptions);
    storageSetJson(EXPORT_OPTIONS_STORAGE_KEY, next);
    set({
      exportOptions: next,
      ...(report
        ? {
            tokenStats: computeTokenStats(
              report,
              selectedPaths,
              activeBookmarks,
              next
            ),
          }
        : {}),
    });
  },

  resetExportOptions: () => {
    const { report, selectedPaths, activeBookmarks } = get();
    const next = { ...DEFAULT_EXPORT_OPTIONS };
    storageSetJson(EXPORT_OPTIONS_STORAGE_KEY, next);
    set({
      exportOptions: next,
      ...(report
        ? {
            tokenStats: computeTokenStats(
              report,
              selectedPaths,
              activeBookmarks,
              next
            ),
          }
        : {}),
    });
  },

  toggleFileSelection: (path) => {
    const { report, selectedPaths, activeBookmarks, exportOptions } = get();
    if (!report) return;
    const file = report.files.find((f) => f.path === path);
    if (!file || file.isBinary) return;

    const next = new Set(selectedPaths);
    if (next.has(path)) {
      next.delete(path);
    } else {
      next.add(path);
    }

    set({
      selectedPaths: next,
      tokenStats: computeTokenStats(report, next, activeBookmarks, exportOptions),
    });
  },

  setVisibleSelection: (paths, checked) => {
    const { report, selectedPaths, activeBookmarks, exportOptions } = get();
    if (!report || !Array.isArray(paths) || paths.length === 0) return;

    const nonBinarySet = new Set(
      report.files.filter((f) => !f.isBinary).map((f) => f.path)
    );
    const next = new Set(selectedPaths);

    for (const p of paths) {
      if (!nonBinarySet.has(p)) continue;
      if (checked) {
        next.add(p);
      } else {
        next.delete(p);
      }
    }

    set({
      selectedPaths: next,
      tokenStats: computeTokenStats(report, next, activeBookmarks, exportOptions),
    });
  },

  selectCoreCustom: () => {
    const { report, ignoreGlobs, activeBookmarks, exportOptions } = get();
    const nextRules = { ...DEFAULT_SELECTION_RULES };
    storageSetJson(SELECTION_RULES_STORAGE_KEY, nextRules);

    if (!report) {
      set({ selectionRules: nextRules });
      return;
    }

    const next = computeCoreCustomSelection(report, ignoreGlobs);
    set({
      selectionRules: nextRules,
      selectedPaths: next,
      tokenStats: computeTokenStats(report, next, activeBookmarks, exportOptions),
    });
  },

  selectFlowsAndFindings: () => {
    const { report, activeBookmarks, exportOptions } = get();
    if (!report) return;

    const nonBinaryPaths = new Set(
      report.files.filter((f) => !f.isBinary).map((f) => f.path)
    );
    const next = new Set();

    if (nonBinaryPaths.has("manifest.json")) {
      next.add("manifest.json");
    }

    for (const flow of report.flows) {
      if (nonBinaryPaths.has(flow.sender.file)) next.add(flow.sender.file);
      if (nonBinaryPaths.has(flow.receiver.file)) next.add(flow.receiver.file);
    }

    for (const chain of report.flowChains ?? []) {
      if (nonBinaryPaths.has(chain.hop1?.sender?.file)) next.add(chain.hop1.sender.file);
      if (nonBinaryPaths.has(chain.hop1?.receiver?.file)) next.add(chain.hop1.receiver.file);
      if (nonBinaryPaths.has(chain.hop2?.receiver?.file)) next.add(chain.hop2.receiver.file);
    }

    for (const finding of report.findings) {
      if (nonBinaryPaths.has(finding.file)) next.add(finding.file);
    }

    set({
      selectedPaths: next,
      tokenStats: computeTokenStats(report, next, activeBookmarks, exportOptions),
    });
  },

  selectAllText: () => {
    const { report, activeBookmarks, exportOptions } = get();
    if (!report) return;
    const next = new Set();
    for (const file of report.files) {
      if (!file.isBinary) {
        next.add(file.path);
      }
    }
    set({
      selectedPaths: next,
      tokenStats: computeTokenStats(report, next, activeBookmarks, exportOptions),
    });
  },

  selectNone: () => {
    const { report, activeBookmarks, exportOptions } = get();
    const next = new Set();
    set({
      selectedPaths: next,
      tokenStats: computeTokenStats(report, next, activeBookmarks, exportOptions),
    });
  },

  includeTrojanVendors: () => {
    const { report, selectedPaths, activeBookmarks, exportOptions } = get();
    if (!report) return;

    const next = new Set(selectedPaths);
    let added = false;
    for (const file of report.files) {
      if (!file.isBinary && file.hasTrojanApi) {
        if (!next.has(file.path)) {
          next.add(file.path);
          added = true;
        }
      }
    }

    if (!added) return;
    set({
      selectedPaths: next,
      tokenStats: computeTokenStats(report, next, activeBookmarks, exportOptions),
    });
  },

  buildChunkedXmlBundle: (overrideOptions = null) => {
    const {
      report,
      selectedPaths,
      exportOptions,
      urlWatchlist,
      urlWhitelist,
      activeBookmarks,
    } = get();
    if (!report) return null;

    const merged = overrideOptions
      ? sanitizeExportOptions(overrideOptions, exportOptions)
      : exportOptions;

    return exportChunkedGeminiXml(report, {
      ...merged,
      selectedPaths,
      watchlist: urlWatchlist,
      whitelist: urlWhitelist,
      bookmarks: activeBookmarks,
    });
  },

  buildXmlBundle: () => {
    const {
      report,
      selectedPaths,
      exportOptions,
      urlWatchlist,
      urlWhitelist,
      activeBookmarks,
    } = get();
    if (!report) return "";
    return exportGeminiXml(report, {
      selectedPaths,
      stripMediaB64: exportOptions.stripMediaB64,
      useCanonicalContent: exportOptions.useCanonicalContent,
      includeInfoFlows: exportOptions.includeInfoFlows,
      includeAnalystNotes: exportOptions.includeAnalystNotes,
      promptPreset: exportOptions.promptPreset,
      watchlist: urlWatchlist,
      whitelist: urlWhitelist,
      bookmarks: activeBookmarks,
    });
  },
}));