import { runPipeline } from "../engine/runPipeline.js";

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

  if (msg.type === "ANALYZE") {
    const { requestId, buffer, fileName } = msg;
    try {
      const report = await runPipeline(buffer, {
        fileName,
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

      self.postMessage({
        type: "RESULT",
        requestId,
        report,
      });
    } catch (err) {
      self.postMessage({
        type: "ERROR",
        requestId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
};