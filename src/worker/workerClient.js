import AnalysisWorker from "virtual:analysis-worker";
import { runPipeline } from "../engine/runPipeline.js";

const HANDSHAKE_TIMEOUT_MS = 1500;

let workerInstance = null;
let workerStatus = "idle"; // "idle" | "ready" | "fallback"
let requestCounter = 0;
const pendingRequests = new Map();

// Mirrored stateful cache when running in file:// main-thread fallback mode
const fallbackFilesByPath = new Map();
let fallbackMetadata = null;

function clearFallbackCache() {
  fallbackFilesByPath.clear();
  fallbackMetadata = null;
}

function populateFallbackCache(report) {
  clearFallbackCache();
  if (!report || !Array.isArray(report.files)) return;
  fallbackMetadata = report.metadata ?? null;
  for (const file of report.files) {
    fallbackFilesByPath.set(file.path, file);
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

  const report = await runPipeline(arrayBuffer, {
    fileName,
    ignoreGlobs,
    onProgress,
    yieldToMain: true,
  });
  populateFallbackCache(report);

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

    // Collect unique non-empty ArrayBuffers for zero-copy transfer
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

  const report = await runPipeline(
    { kind: "folder", folderName, entries },
    {
      fileName: folderName,
      ignoreGlobs,
      onProgress,
      yieldToMain: true,
    }
  );
  populateFallbackCache(report);

  return {
    report,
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
  return {
    filesByPath: fallbackFilesByPath,
    metadata: fallbackMetadata,
  };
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