import { create } from "zustand";
import {
  analyzePackage,
  analyzeFolder,
  closePackage,
  normalizeFileInPackage,
  forceScanFileInPackage,
} from "../worker/workerClient.js";
import {
  estimateSelectedTokens,
  exportGeminiXml,
} from "../engine/xmlExporter.js";
import {
  DEFAULT_IGNORE_GLOBS,
  parseIgnoreGlobs,
  matchesIgnoreGlobs,
  assignPriorityGroup,
} from "../engine/vendorAndEntropy.js";
import {
  storageGet,
  storageSet,
  storageGetJson,
  storageSetJson,
} from "../utils/safeStorage.js";

const IGNORE_GLOBS_STORAGE_KEY = "ignore_globs";
const SELECTION_RULES_STORAGE_KEY = "selection_rules";
const WORD_WRAP_STORAGE_KEY = "word_wrap";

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

const EMPTY_TOKEN_STATS = {
  selectedCount: 0,
  totalChars: 0,
  approxTokens: 0,
};

let activeRunCounter = 0;
let jumpNonceCounter = 0;

function loadInitialIgnoreGlobs() {
  const saved = storageGet(IGNORE_GLOBS_STORAGE_KEY, null);
  return typeof saved === "string" ? saved : DEFAULT_IGNORE_GLOBS;
}

function loadInitialWordWrap() {
  return storageGet(WORD_WRAP_STORAGE_KEY, "false") === "true";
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
    if (file.isVendor && !rules.includeVendor) continue;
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

/**
 * Immutably merges a single-file FILE_UPDATED delta from the worker or fallback cache
 * into the active AnalysisReport.
 */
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

  const nextMetadata = delta.manifestEntrypoints
    ? { ...report.metadata, manifestEntrypoints: delta.manifestEntrypoints }
    : report.metadata;

  return {
    ...report,
    metadata: nextMetadata,
    files: nextFiles,
    endpoints: delta.endpoints ?? report.endpoints,
    flows: delta.flows ?? report.flows,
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
  rightTab: "flows",
  fileFilter: "",
  contextFilter: "ALL",
  includedOnly: false,
  ignoreGlobs: loadInitialIgnoreGlobs(),
  selectionRules: loadInitialSelectionRules(),

  analyzeFile: async (file) => {
    if (!file) return;
    if (get().isAnalyzing) return;

    const runId = ++activeRunCounter;
    const ignoreGlobs = get().ignoreGlobs;

    set({
      isAnalyzing: true,
      busyFilePath: null,
      fileActionNotice: null,
      error: null,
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
      const tokenStats = estimateSelectedTokens(report, selectedPaths);
      const activePath = pickInitialActivePath(report.files);
      const defaultTab =
        report.flows.length > 0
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
        activePath,
        activeViewMode: "canonical",
        busyFilePath: null,
        fileActionNotice: null,
        jumpTarget: null,
        rightTab: defaultTab,
        fileFilter: "",
        contextFilter: "ALL",
        includedOnly: false,
        selectionRules: { ...DEFAULT_SELECTION_RULES },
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
    const ignoreGlobs = get().ignoreGlobs;

    set({
      isAnalyzing: true,
      busyFilePath: null,
      fileActionNotice: null,
      error: null,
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
      const tokenStats = estimateSelectedTokens(report, selectedPaths);
      const activePath = pickInitialActivePath(report.files);
      const defaultTab =
        report.flows.length > 0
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
        activePath,
        activeViewMode: "canonical",
        busyFilePath: null,
        fileActionNotice: null,
        jumpTarget: null,
        rightTab: defaultTab,
        fileFilter: "",
        contextFilter: "ALL",
        includedOnly: false,
        selectionRules: { ...DEFAULT_SELECTION_RULES },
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
    set({
      report: null,
      runtime: null,
      isAnalyzing: false,
      progress: null,
      error: null,
      selectedPaths: new Set(),
      tokenStats: EMPTY_TOKEN_STATS,
      activePath: null,
      activeViewMode: "canonical",
      busyFilePath: null,
      fileActionNotice: null,
      jumpTarget: null,
      rightTab: "flows",
      fileFilter: "",
      contextFilter: "ALL",
      includedOnly: false,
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
    const { report } = get();
    if (!report) return;
    const exists = report.files.some((f) => f.path === path);
    if (!exists) return;
    // Reset to canonical formatted view and clear stale jump target / file notice
    set({
      activePath: path,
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

  jumpToLocation: (path, line) => {
    const { report } = get();
    if (!report) return;
    const targetFile = report.files.find((f) => f.path === path);
    if (!targetFile) return;

    const safeLine = Math.max(
      1,
      Number.isFinite(Number(line)) ? Math.trunc(Number(line)) : 1
    );
    const nonce = ++jumpNonceCounter;

    // Always snap to canonical view so AST line numbers align 1:1 with displayed lines
    set({
      activePath: path,
      activeViewMode: "canonical",
      fileActionNotice: null,
      jumpTarget: {
        path,
        line: safeLine,
        nonce,
      },
    });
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
      const tokenStats = estimateSelectedTokens(
        updatedReport,
        currentState.selectedPaths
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
      const tokenStats = estimateSelectedTokens(
        updatedReport,
        currentState.selectedPaths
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
    if (tab === "flows" || tab === "findings" || tab === "urls") {
      set({ rightTab: tab });
    }
  },

  setFileFilter: (value) => set({ fileFilter: String(value ?? "") }),

  setContextFilter: (ctx) => set({ contextFilter: String(ctx || "ALL") }),

  setIncludedOnly: (value) => set({ includedOnly: Boolean(value) }),

  setIgnoreGlobs: (value) => {
    const nextGlobs = String(value ?? "");
    storageSet(IGNORE_GLOBS_STORAGE_KEY, nextGlobs);

    const { report, selectionRules } = get();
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
      tokenStats: estimateSelectedTokens(updatedReport, nextSelected),
    });
  },

  updateSelectionRules: (patch) => {
    const { report, selectionRules, ignoreGlobs } = get();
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
      tokenStats: estimateSelectedTokens(report, nextSelected),
    });
  },

  toggleFileSelection: (path) => {
    const { report, selectedPaths } = get();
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
      tokenStats: estimateSelectedTokens(report, next),
    });
  },

  setVisibleSelection: (paths, checked) => {
    const { report, selectedPaths } = get();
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
      tokenStats: estimateSelectedTokens(report, next),
    });
  },

  selectCoreCustom: () => {
    const { report, ignoreGlobs } = get();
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
      tokenStats: estimateSelectedTokens(report, next),
    });
  },

  selectFlowsAndFindings: () => {
    const { report } = get();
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

    for (const finding of report.findings) {
      if (nonBinaryPaths.has(finding.file)) next.add(finding.file);
    }

    set({
      selectedPaths: next,
      tokenStats: estimateSelectedTokens(report, next),
    });
  },

  selectAllText: () => {
    const { report } = get();
    if (!report) return;
    const next = new Set();
    for (const file of report.files) {
      if (!file.isBinary) {
        next.add(file.path);
      }
    }
    set({
      selectedPaths: next,
      tokenStats: estimateSelectedTokens(report, next),
    });
  },

  selectNone: () => {
    const { report } = get();
    const next = new Set();
    set({
      selectedPaths: next,
      tokenStats: report ? estimateSelectedTokens(report, next) : EMPTY_TOKEN_STATS,
    });
  },

  includeTrojanVendors: () => {
    const { report, selectedPaths } = get();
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
      tokenStats: estimateSelectedTokens(report, next),
    });
  },

  buildXmlBundle: () => {
    const { report, selectedPaths } = get();
    if (!report) return "";
    return exportGeminiXml(report, { selectedPaths });
  },
}));