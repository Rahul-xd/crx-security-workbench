import { create } from "zustand";
import { analyzePackage } from "../worker/workerClient.js";
import { estimateSelectedTokens, exportGeminiXml } from "../engine/xmlExporter.js";

const EMPTY_TOKEN_STATS = {
  selectedCount: 0,
  totalChars: 0,
  approxTokens: 0,
};

let activeRunCounter = 0;
let jumpNonceCounter = 0;

function pickInitialActivePath(files) {
  if (!Array.isArray(files) || files.length === 0) return null;
  const manifest = files.find((f) => !f.isBinary && f.path === "manifest.json");
  if (manifest) return manifest.path;
  const firstText = files.find((f) => !f.isBinary);
  if (firstText) return firstText.path;
  return files[0].path;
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
  jumpTarget: null,
  rightTab: "flows",
  fileFilter: "",

  analyzeFile: async (file) => {
    if (!file) return;
    if (get().isAnalyzing) return;

    const runId = ++activeRunCounter;
    set({
      isAnalyzing: true,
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
        onProgress: (progress) => {
          if (runId !== activeRunCounter) return;
          set({ progress });
        },
      });

      if (runId !== activeRunCounter) return;

      const selectedPaths = new Set();
      for (const entry of report.files) {
        if (!entry.isBinary) {
          selectedPaths.add(entry.path);
        }
      }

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
        jumpTarget: null,
        rightTab: defaultTab,
        fileFilter: "",
      });
    } catch (err) {
      if (runId !== activeRunCounter) return;
      set({
        isAnalyzing: false,
        progress: null,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  },

  clearError: () => set({ error: null }),

  setActivePath: (path) => {
    const { report } = get();
    if (!report) return;
    const exists = report.files.some((f) => f.path === path);
    if (!exists) return;
    set({ activePath: path, jumpTarget: null });
  },

  jumpToLocation: (path, line) => {
    const { report } = get();
    if (!report) return;
    const targetFile = report.files.find((f) => f.path === path);
    if (!targetFile) return;

    const safeLine = Math.max(1, Number.isFinite(Number(line)) ? Math.trunc(Number(line)) : 1);
    const nonce = ++jumpNonceCounter;

    set({
      activePath: path,
      jumpTarget: {
        path,
        line: safeLine,
        nonce,
      },
    });
  },

  setRightTab: (tab) => {
    if (tab === "flows" || tab === "findings" || tab === "urls") {
      set({ rightTab: tab });
    }
  },

  setFileFilter: (value) => set({ fileFilter: String(value ?? "") }),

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

  selectNone: () => {
    const { report } = get();
    const next = new Set();
    set({
      selectedPaths: next,
      tokenStats: report ? estimateSelectedTokens(report, next) : EMPTY_TOKEN_STATS,
    });
  },

  buildXmlBundle: () => {
    const { report, selectedPaths } = get();
    if (!report) return "";
    return exportGeminiXml(report, { selectedPaths });
  },
}));