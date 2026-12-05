import AnalysisWorker from "virtual:analysis-worker";
import { runPipeline } from "../engine/runPipeline.js";

const HANDSHAKE_TIMEOUT_MS = 1500;

let workerInstance = null;
let workerStatus = "idle"; // "idle" | "ready" | "fallback"
let requestCounter = 0;
const pendingRequests = new Map();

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

    if (msg.type === "PONG") {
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
 * automatically falling back to chunked main-thread execution if file:// blocks workers.
 */
export async function analyzePackage(arrayBuffer, options = {}) {
  const { fileName = "package.crx", onProgress = null } = options;
  const workerReady = await ensureWorkerReady();

  if (workerReady && workerInstance) {
    const requestId = nextRequestId("analyze");
    const report = await new Promise((resolve, reject) => {
      pendingRequests.set(requestId, {
        resolve,
        reject,
        timeoutId: null,
        onProgress,
      });

      // Zero-copy transfer only after worker handshake succeeded
      workerInstance.postMessage(
        { type: "ANALYZE", requestId, buffer: arrayBuffer, fileName },
        [arrayBuffer]
      );
    });

    return {
      report,
      runtime: "worker",
    };
  }

  // Graceful main-thread fallback (keeps UI responsive via setTimeout(0) yields)
  const report = await runPipeline(arrayBuffer, {
    fileName,
    onProgress,
    yieldToMain: true,
  });

  return {
    report,
    runtime: "main-thread-fallback",
  };
}

export function terminateAnalysisWorker() {
  if (workerInstance) {
    workerInstance.terminate();
    workerInstance = null;
  }
  if (workerStatus === "ready") {
    workerStatus = "idle";
  }
}