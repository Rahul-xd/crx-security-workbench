import AnalysisWorker from "virtual:analysis-worker";
import {
  runPipeline,
  createPackageCacheFromReport,
  normalizeAndRescanFile,
  forceScanFile,
  rebuildDerivedPackageData,
} from "../engine/runPipeline.js";
import { searchCachedFiles } from "../engine/globalSearch.js";
import { indexFileSymbols } from "../engine/symbolIndexer.js";

const HANDSHAKE_TIMEOUT_MS = 1500;
const MAX_SYMBOL_CACHE_FILES = 3;
const JS_SYMBOL_EXT_RE = /\.(js|mjs|cjs|jsx|ts|tsx)$/i;

let workerInstance = null;
let workerStatus = "idle"; // "idle" | "ready" | "fallback"
let requestCounter = 0;
const pendingRequests = new Map();

// Mirrored stateful cache when running in file:// main-thread fallback mode
let fallbackPackageCache = null;
const fallbackSymbolCache = new Map();

function clearFallbackCache() {
  fallbackPackageCache = null;
  fallbackSymbolCache.clear();
}

function getFallbackCachedSymbolIndex(path) {
  if (!fallbackSymbolCache.has(path)) return null;
  const cached = fallbackSymbolCache.get(path);
  fallbackSymbolCache.delete(path);
  fallbackSymbolCache.set(path, cached);
  return cached;
}

function setFallbackCachedSymbolIndex(path, result) {
  if (fallbackSymbolCache.has(path)) {
    fallbackSymbolCache.delete(path);
  } else if (fallbackSymbolCache.size >= MAX_SYMBOL_CACHE_FILES) {
    const oldestKey = fallbackSymbolCache.keys().next().value;
    if (oldestKey !== undefined) {
      fallbackSymbolCache.delete(oldestKey);
    }
  }
  fallbackSymbolCache.set(path, result);
}

function applySingleFileMutationToFallbackCache(path, mutationResult) {
  if (!fallbackPackageCache) return;

  if (mutationResult.astResult) {
    const res = mutationResult.astResult;
    fallbackPackageCache.endpointsByFile.set(path, res.endpoints);
    fallbackPackageCache.astFindingsByFile.set(path, res.findings);
    fallbackPackageCache.urlsByFile.set(path, res.urls);
    if (res.dynamicContexts && res.dynamicContexts.length > 0) {
      fallbackPackageCache.pendingDynamicContexts.push(...res.dynamicContexts);
    }
  }

  if (mutationResult.cssUrls !== null && mutationResult.cssUrls !== undefined) {
    fallbackPackageCache.cssUrlsByFile.set(path, mutationResult.cssUrls);
  }
}

function nextRequestId(prefix) {
  requestCounter += 1;
  return `${prefix}-${requestCounter}`;
}

function rejectAllPending(reason) {
  for (const [, pending] of pendingRequests.entries()) {
    if (pending.timeoutId) clearTimeout(pending.timeoutId);
    pending.reject(new Error(reason));
  }
  pendingRequests.clear();
}

function attachWorkerListeners(worker) {
  worker.onmessage = (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object" || !msg.requestId) return;

    const pending = pendingRequests.get(msg.requestId);
    if (!pending) return;

    if (msg.type === "PROGRESS") {
      if (typeof pending.onProgress === "function") {
        pending.onProgress({
          stage: msg.stage,
          percent: msg.percent,
          detail: msg.detail,
        });
      }
      return;
    }

    pendingRequests.delete(msg.requestId);
    if (pending.timeoutId) clearTimeout(pending.timeoutId);

    if (msg.type === "PONG" || msg.type === "CLOSED") {
      pending.resolve(true);
    } else if (msg.type === "RESULT") {
      pending.resolve(msg.report);
    } else if (msg.type === "SEARCH_RESULT") {
      pending.resolve(msg.result);
    } else if (msg.type === "SYMBOLS_INDEXED") {
      pending.resolve({
        path: msg.path,
        result: msg.result,
      });
    } else if (msg.type === "FILE_UPDATED") {
      pending.resolve({
        path: msg.path,
        updatedFile: msg.updatedFile,
        updatedContextsByPath: msg.updatedContextsByPath ?? [],
        endpoints: msg.endpoints,
        flows: msg.flows,
        flowChains: msg.flowChains ?? [],
        findings: msg.findings,
        urls: msg.urls,
        cssUrls: msg.cssUrls,
        manifestEntrypoints: msg.manifestEntrypoints,
        permissionUsage: msg.permissionUsage,
        stats: msg.stats,
        warning: msg.warning ?? null,
      });
    } else if (msg.type === "ERROR") {
      pending.reject(new Error(msg.error || "Analysis worker failed."));
    }
  };

  worker.onerror = (err) => {
    const message = err?.message || "Web Worker encountered a runtime error.";
    terminateAnalysisWorker();
    workerStatus = "fallback";
    rejectAllPending(message);
  };
}

/**
 * Verifies the worker boots cleanly before transferring any ArrayBuffer.
 * Prevents buffer detachment if file:// blocks Blob workers or times out after 1.5s.
 */
async function ensureWorkerReady() {
  if (workerStatus === "ready" && workerInstance) return true;
  if (workerStatus === "fallback") return false;

  if (typeof Worker === "undefined") {
    workerStatus = "fallback";
    return false;
  }

  try {
    const worker = new AnalysisWorker();
    workerInstance = worker;
    attachWorkerListeners(worker);

    const requestId = nextRequestId("ping");
    const pongReceived = await new Promise((resolve, reject) => {
      const timeoutId = setTimeout(() => {
        pendingRequests.delete(requestId);
        reject(new Error("Worker startup handshake timed out."));
      }, HANDSHAKE_TIMEOUT_MS);

      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId,
        onProgress: null,
      });

      worker.postMessage({ type: "PING", requestId });
    });

    if (pongReceived) {
      workerStatus = "ready";
      return true;
    }
  } catch {
    terminateAnalysisWorker();
    workerStatus = "fallback";
  }

  return false;
}

/**
 * Analyzes a CRX/ZIP ArrayBuffer via Web Worker (zero-copy transfer),
 * falling back cleanly to chunked main-thread execution if file:// blocks workers.
 */
export async function analyzePackage(arrayBuffer, options = {}) {
  const { fileName = "package.crx", ignoreGlobs = "", onProgress = null } = options;
  const workerReady = await ensureWorkerReady();

  if (workerReady && workerInstance) {
    clearFallbackCache();
    const requestId = nextRequestId("analyze");
    const report = await new Promise((resolve, reject) => {
      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId: null,
        onProgress,
      });

      workerInstance.postMessage(
        {
          type: "ANALYZE",
          requestId,
          buffer: arrayBuffer,
          fileName,
          ignoreGlobs,
        },
        [arrayBuffer]
      );
    });

    return {
      report,
      runtime: "worker",
    };
  }

  clearFallbackCache();
  const report = await runPipeline(arrayBuffer, {
    fileName,
    ignoreGlobs,
    onProgress,
    yieldToMain: true,
  });
  fallbackPackageCache = createPackageCacheFromReport(report);

  return {
    report,
    runtime: "main-thread-fallback",
  };
}

/**
 * Analyzes pre-read unpacked folder entries via Web Worker (zero-copy ArrayBuffer transfer),
 * mirrored cleanly in main-thread fallback mode.
 */
export async function analyzeFolder(entries, options = {}) {
  const { folderName = "unpacked-extension", ignoreGlobs = "", onProgress = null } = options;
  const workerReady = await ensureWorkerReady();

  if (workerReady && workerInstance) {
    clearFallbackCache();
    const requestId = nextRequestId("analyze-folder");

    const transferSet = new Set();
    for (const item of entries ?? []) {
      if (item && item.buffer instanceof ArrayBuffer && item.buffer.byteLength > 0) {
        transferSet.add(item.buffer);
      }
    }

    const report = await new Promise((resolve, reject) => {
      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId: null,
        onProgress,
      });

      workerInstance.postMessage(
        {
          type: "ANALYZE_FOLDER",
          requestId,
          folderName,
          entries,
          ignoreGlobs,
        },
        [...transferSet]
      );
    });

    return {
      report,
      runtime: "worker",
    };
  }

  clearFallbackCache();
  const report = await runPipeline(
    { kind: "folder", folderName, entries },
    {
      fileName: folderName,
      ignoreGlobs,
      onProgress,
      yieldToMain: true,
    }
  );
  fallbackPackageCache = createPackageCacheFromReport(report);

  return {
    report,
    runtime: "main-thread-fallback",
  };
}

/**
 * Formats/deobfuscates a single cached file on demand (`mode`: "auto" | "light" | "deep-ast")
 * and returns only the mutated file plus recomputed derived package data.
 */
export async function normalizeFileInPackage(path, options = {}) {
  const { mode = "auto" } = options;

  if (workerStatus === "ready" && workerInstance) {
    const requestId = nextRequestId("normalize");
    const delta = await new Promise((resolve, reject) => {
      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId: null,
        onProgress: null,
      });

      workerInstance.postMessage({
        type: "NORMALIZE_FILE",
        requestId,
        path,
        mode,
      });
    });

    return {
      ...delta,
      runtime: "worker",
    };
  }

  if (!fallbackPackageCache) {
    throw new Error("No active package is cached. Please re-open the extension.");
  }

  const fileObj = fallbackPackageCache.filesByPath.get(path);
  if (!fileObj) {
    throw new Error(`File "${path}" was not found in the active package.`);
  }

  const mutationResult = normalizeAndRescanFile(fileObj, mode);
  fallbackSymbolCache.delete(path);
  applySingleFileMutationToFallbackCache(path, mutationResult);
  const derived = rebuildDerivedPackageData(fallbackPackageCache);

  return {
    path,
    updatedFile: { ...mutationResult.file },
    warning: mutationResult.warning,
    ...derived,
    flowChains: derived.flowChains ?? [],
    runtime: "main-thread-fallback",
  };
}

/**
 * Forces an AST scan (with optional fast lightFormatJs first) on a skipped Tier-3,
 * vendor, locale, or oversized JS file without re-unpacking the archive.
 */
export async function forceScanFileInPackage(path, options = {}) {
  const { formatFirst = true } = options;

  if (workerStatus === "ready" && workerInstance) {
    const requestId = nextRequestId("force-scan");
    const delta = await new Promise((resolve, reject) => {
      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId: null,
        onProgress: null,
      });

      workerInstance.postMessage({
        type: "FORCE_SCAN_FILE",
        requestId,
        path,
        formatFirst,
      });
    });

    return {
      ...delta,
      runtime: "worker",
    };
  }

  if (!fallbackPackageCache) {
    throw new Error("No active package is cached. Please re-open the extension.");
  }

  const fileObj = fallbackPackageCache.filesByPath.get(path);
  if (!fileObj) {
    throw new Error(`File "${path}" was not found in the active package.`);
  }

  const mutationResult = forceScanFile(fileObj, { formatFirst });
  fallbackSymbolCache.delete(path);
  applySingleFileMutationToFallbackCache(path, mutationResult);
  const derived = rebuildDerivedPackageData(fallbackPackageCache);

  return {
    path,
    updatedFile: { ...mutationResult.file },
    warning: mutationResult.warning,
    ...derived,
    flowChains: derived.flowChains ?? [],
    runtime: "main-thread-fallback",
  };
}

/**
 * Runs literal or regex cross-file search inside the Web Worker's cached filesByPath
 * (zero re-transfer of file contents), mirrored cleanly in file:// fallback mode.
 */
export async function searchFilesInPackage(options = {}) {
  const {
    query = "",
    isRegex = false,
    caseSensitive = false,
    wholeWord = false,
    scope = "all",
    selectedPaths = null,
  } = options;

  const selectedPathArray =
    scope === "selected"
      ? selectedPaths instanceof Set
        ? [...selectedPaths]
        : Array.isArray(selectedPaths)
          ? selectedPaths
          : []
      : null;

  if (workerStatus === "ready" && workerInstance) {
    const requestId = nextRequestId("search");
    const result = await new Promise((resolve, reject) => {
      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId: null,
        onProgress: null,
      });

      workerInstance.postMessage({
        type: "SEARCH_FILES",
        requestId,
        query,
        isRegex,
        caseSensitive,
        wholeWord,
        scope,
        selectedPaths: selectedPathArray,
      });
    });

    return {
      result,
      runtime: "worker",
    };
  }

  if (!fallbackPackageCache) {
    throw new Error("No active package is cached. Please re-open the extension.");
  }

  const files = fallbackPackageCache.fileOrder
    .map((p) => fallbackPackageCache.filesByPath.get(p))
    .filter(Boolean);

  const result = searchCachedFiles(files, {
    query,
    isRegex,
    caseSensitive,
    wholeWord,
    scope,
    selectedPaths: selectedPathArray,
  });

  return {
    result,
    runtime: "main-thread-fallback",
  };
}

/**
 * Lazily indexes local JS symbol definitions and references for a single cached file
 * via Worker RPC (with 3-file LRU), mirrored cleanly in file:// main-thread fallback mode.
 */
export async function indexFileSymbolsInPackage(path) {
  if (!path || typeof path !== "string") {
    return {
      path: path ?? "",
      result: { ok: false, reason: "unsupported", defs: [], refs: [] },
      runtime: workerStatus === "ready" ? "worker" : "main-thread-fallback",
    };
  }

  if (workerStatus === "ready" && workerInstance) {
    const requestId = nextRequestId("symbols");
    const payload = await new Promise((resolve, reject) => {
      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId: null,
        onProgress: null,
      });

      workerInstance.postMessage({
        type: "INDEX_SYMBOLS",
        requestId,
        path,
      });
    });

    return {
      path: payload.path,
      result: payload.result,
      runtime: "worker",
    };
  }

  const fileObj = fallbackPackageCache?.filesByPath.get(path);
  if (
    !fileObj ||
    fileObj.isBinary ||
    !JS_SYMBOL_EXT_RE.test(path) ||
    typeof fileObj.content !== "string"
  ) {
    return {
      path,
      result: { ok: false, reason: "unsupported", defs: [], refs: [] },
      runtime: "main-thread-fallback",
    };
  }

  let result = getFallbackCachedSymbolIndex(path);
  if (!result) {
    result = indexFileSymbols(fileObj.content ?? "");
    setFallbackCachedSymbolIndex(path, result);
  }

  return {
    path,
    result,
    runtime: "main-thread-fallback",
  };
}

/**
 * Clears the cached package inside the Web Worker and main-thread fallback cache.
 */
export async function closePackage() {
  clearFallbackCache();

  if (workerStatus === "ready" && workerInstance) {
    const requestId = nextRequestId("close");
    try {
      await new Promise((resolve, reject) => {
        const timeoutId = setTimeout(() => {
          pendingRequests.delete(requestId);
          resolve(false);
        }, 1000);

        pendingRequests.set(requestId, {
          resolve,
          reject,
          timeoutId,
          onProgress: null,
        });

        workerInstance.postMessage({ type: "CLOSE_PACKAGE", requestId });
      });
    } catch {
      // Ignore close failure if worker already terminated
    }
  }
}

export function getFallbackCachedPackage() {
  return fallbackPackageCache;
}

export function terminateAnalysisWorker() {
  clearFallbackCache();
  if (workerInstance) {
    workerInstance.terminate();
    workerInstance = null;
  }
  if (workerStatus === "ready") {
    workerStatus = "idle";
  }
}