import { runPipeline } from "../engine/runPipeline.js";

// Stateful worker cache for the currently open package (cleared on new load or CLOSE_PACKAGE)
const cachedFilesByPath = new Map();
let cachedMetadata = null;

function clearWorkerCache() {
  cachedFilesByPath.clear();
  cachedMetadata = null;
}

function populateWorkerCache(report) {
  clearWorkerCache();
  if (!report || !Array.isArray(report.files)) return;
  cachedMetadata = report.metadata ?? null;
  for (const file of report.files) {
    cachedFilesByPath.set(file.path, file);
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

      const report = await runPipeline(pipelineInput, {
        fileName: folderName || fileName || "package.crx",
        ignoreGlobs: ignoreGlobs ?? "",
        yieldToMain: false,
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

      populateWorkerCache(report);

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
  }
};