import {
  runPipeline,
  createPackageCacheFromReport,
  normalizeAndRescanFile,
  forceScanFile,
  rebuildDerivedPackageData,
} from "../engine/runPipeline.js";
import { sha256Hex } from "../engine/crxUnpacker.js";
import { searchCachedFiles } from "../engine/globalSearch.js";
import { indexFileSymbols } from "../engine/symbolIndexer.js";

const MAX_SYMBOL_CACHE_FILES = 3;
const JS_SYMBOL_EXT_RE = /\.(js|mjs|cjs|jsx|ts|tsx)$/i;

// Stateful worker cache for the active package (cleared on new load or CLOSE_PACKAGE)
let packageCache = null;
// 3-file LRU cache for lazy per-file symbol indexes
const symbolIndexCache = new Map();

function clearWorkerCache() {
  packageCache = null;
  symbolIndexCache.clear();
}

function getCachedSymbolIndex(path) {
  if (!symbolIndexCache.has(path)) return null;
  const cached = symbolIndexCache.get(path);
  symbolIndexCache.delete(path);
  symbolIndexCache.set(path, cached);
  return cached;
}

function setCachedSymbolIndex(path, result) {
  if (symbolIndexCache.has(path)) {
    symbolIndexCache.delete(path);
  } else if (symbolIndexCache.size >= MAX_SYMBOL_CACHE_FILES) {
    const oldestKey = symbolIndexCache.keys().next().value;
    if (oldestKey !== undefined) {
      symbolIndexCache.delete(oldestKey);
    }
  }
  symbolIndexCache.set(path, result);
}

function applySingleFileMutationToCache(path, mutationResult) {
  if (!packageCache) return;

  if (mutationResult.astResult) {
    const res = mutationResult.astResult;
    packageCache.endpointsByFile.set(path, res.endpoints);
    packageCache.astFindingsByFile.set(path, res.findings);
    packageCache.urlsByFile.set(path, res.urls);
    if (res.dynamicContexts && res.dynamicContexts.length > 0) {
      packageCache.pendingDynamicContexts.push(...res.dynamicContexts);
    }
  }

  if (mutationResult.cssUrls !== null && mutationResult.cssUrls !== undefined) {
    packageCache.cssUrlsByFile.set(path, mutationResult.cssUrls);
  }
}

self.onmessage = async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "PING") {
    self.postMessage({
      type: "PONG",
      requestId: msg.requestId,
    });
    return;
  }

  if (msg.type === "CLOSE_PACKAGE") {
    clearWorkerCache();
    self.postMessage({
      type: "CLOSED",
      requestId: msg.requestId,
    });
    return;
  }

  if (msg.type === "ANALYZE" || msg.type === "ANALYZE_FOLDER") {
    const { requestId, fileName, folderName, ignoreGlobs } = msg;
    clearWorkerCache();

    try {
      const pipelineInput =
        msg.type === "ANALYZE_FOLDER"
          ? {
              kind: "folder",
              folderName: folderName || fileName || "unpacked-folder",
              entries: msg.entries ?? [],
            }
          : msg.buffer;

      let binaryPreviewMap = null;
      const report = await runPipeline(pipelineInput, {
        fileName: folderName || fileName || "package.crx",
        ignoreGlobs: ignoreGlobs ?? "",
        yieldToMain: false,
        onBinaryPreviewMap(map) {
          binaryPreviewMap = map;
        },
        onProgress(progress) {
          self.postMessage({
            type: "PROGRESS",
            requestId,
            stage: progress.stage,
            percent: progress.percent,
            detail: progress.detail,
          });
        },
      });

      packageCache = createPackageCacheFromReport(report, binaryPreviewMap);

      self.postMessage({
        type: "RESULT",
        requestId,
        report,
      });
    } catch (err) {
      clearWorkerCache();
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === "NORMALIZE_FILE") {
    const { requestId, path, mode = "auto" } = msg;
    try {
      if (!packageCache) {
        throw new Error("No active package is cached in the worker. Please re-open the extension.");
      }
      const fileObj = packageCache.filesByPath.get(path);
      if (!fileObj) {
        throw new Error(`File "${path}" was not found in the active package.`);
      }

      const mutationResult = normalizeAndRescanFile(fileObj, mode);
      symbolIndexCache.delete(path);
      applySingleFileMutationToCache(path, mutationResult);
      const derived = rebuildDerivedPackageData(packageCache);

      self.postMessage({
        type: "FILE_UPDATED",
        requestId,
        path,
        updatedFile: mutationResult.file,
        warning: mutationResult.warning,
        ...derived,
        flowChains: derived.flowChains ?? [],
      });
    } catch (err) {
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === "FORCE_SCAN_FILE") {
    const { requestId, path, formatFirst = true } = msg;
    try {
      if (!packageCache) {
        throw new Error("No active package is cached in the worker. Please re-open the extension.");
      }
      const fileObj = packageCache.filesByPath.get(path);
      if (!fileObj) {
        throw new Error(`File "${path}" was not found in the active package.`);
      }

      const mutationResult = forceScanFile(fileObj, { formatFirst });
      symbolIndexCache.delete(path);
      applySingleFileMutationToCache(path, mutationResult);
      const derived = rebuildDerivedPackageData(packageCache);

      self.postMessage({
        type: "FILE_UPDATED",
        requestId,
        path,
        updatedFile: mutationResult.file,
        warning: mutationResult.warning,
        ...derived,
        flowChains: derived.flowChains ?? [],
      });
    } catch (err) {
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === "SEARCH_FILES") {
    const {
      requestId,
      query = "",
      isRegex = false,
      caseSensitive = false,
      wholeWord = false,
      scope = "all",
      selectedPaths = null,
    } = msg;

    try {
      if (!packageCache) {
        throw new Error("No active package is cached in the worker.");
      }
      const files = packageCache.fileOrder
        .map((p) => packageCache.filesByPath.get(p))
        .filter(Boolean);

      const result = searchCachedFiles(files, {
        query,
        isRegex,
        caseSensitive,
        wholeWord,
        scope,
        selectedPaths,
      });

      self.postMessage({
        type: "SEARCH_RESULT",
        requestId,
        result,
      });
    } catch (err) {
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === "INDEX_SYMBOLS") {
    const { requestId, path } = msg;
    try {
      const fileObj = packageCache?.filesByPath.get(path);
      if (
        !fileObj ||
        fileObj.isBinary ||
        !JS_SYMBOL_EXT_RE.test(path) ||
        typeof fileObj.content !== "string"
      ) {
        self.postMessage({
          type: "SYMBOLS_INDEXED",
          requestId,
          path,
          result: { ok: false, reason: "unsupported", defs: [], refs: [] },
        });
        return;
      }

      let result = getCachedSymbolIndex(path);
      if (!result) {
        result = indexFileSymbols(fileObj.content ?? "");
        setCachedSymbolIndex(path, result);
      }

      self.postMessage({
        type: "SYMBOLS_INDEXED",
        requestId,
        path,
        result,
      });
    } catch (err) {
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === "GET_BINARY_PREVIEW") {
    const { requestId, path } = msg;
    try {
      const entry = packageCache?.binaryPreviewMap?.get(path) ?? null;
      if (!entry || !(entry.bytes instanceof Uint8Array)) {
        self.postMessage({
          type: "BINARY_PREVIEW",
          requestId,
          path,
          ok: false,
          reason: "unavailable",
          mime: null,
          buffer: null,
        });
        return;
      }

      // Clone a fresh transferable slice so cached Uint8Array never detaches on repeat opens
      const buffer = entry.bytes.slice().buffer;
      self.postMessage(
        {
          type: "BINARY_PREVIEW",
          requestId,
          path,
          ok: true,
          reason: null,
          mime: entry.mime,
          buffer,
        },
        [buffer]
      );
    } catch (err) {
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }

  if (msg.type === "HASH_FILE") {
    const { requestId, path } = msg;
    try {
      const fileObj = packageCache?.filesByPath.get(path) ?? null;
      if (!fileObj) {
        self.postMessage({
          type: "FILE_HASHED",
          requestId,
          path,
          ok: false,
          sha256: null,
          reason: "uninflated",
        });
        return;
      }

      if (typeof fileObj.sha256 === "string" && fileObj.sha256.length > 0) {
        self.postMessage({
          type: "FILE_HASHED",
          requestId,
          path,
          ok: true,
          sha256: fileObj.sha256,
          reason: null,
        });
        return;
      }

      const textSource =
        !fileObj.isBinary
          ? fileObj.rawContent !== null && fileObj.rawContent !== undefined
            ? fileObj.rawContent
            : fileObj.content
          : null;

      if (typeof textSource === "string") {
        const sha256 = await sha256Hex(new TextEncoder().encode(textSource));
        fileObj.sha256 = sha256;
        self.postMessage({
          type: "FILE_HASHED",
          requestId,
          path,
          ok: true,
          sha256,
          reason: null,
        });
        return;
      }

      self.postMessage({
        type: "FILE_HASHED",
        requestId,
        path,
        ok: false,
        sha256: null,
        reason: "uninflated",
      });
    } catch (err) {
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
    return;
  }
};