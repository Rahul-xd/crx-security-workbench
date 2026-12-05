import { unpackCrx } from "./crxUnpacker.js";
import { auditManifest, propagateHtmlScriptContexts } from "./manifestAuditor.js";
import { analyzeJavaScriptFile } from "./astAnalyzer.js";
import { linkCrossContextFlows } from "./flowLinker.js";

const JS_EXT_RE = /\.(js|mjs|cjs)$/i;
const MAX_AUTO_AST_BYTES = 2 * 1024 * 1024; // 2 MB Tier-3 cutoff for v0.1
const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

function yieldTick() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function reportProgress(onProgress, stage, percent, detail) {
  if (typeof onProgress === "function") {
    onProgress({ stage, percent, detail });
  }
}

/**
 * Pure, UI-free v0.1 analysis pipeline.
 * Runs identically in a Web Worker or main-thread fallback and returns a plain JSON AnalysisReport.
 */
export async function runPipeline(arrayBuffer, options = {}) {
  const { fileName = "package.crx", onProgress = null, yieldToMain = false } = options;
  const start = performance.now();

  reportProgress(onProgress, "unpack", 10, "Unpacking archive and computing SHA-256...");
  const unpacked = await unpackCrx(arrayBuffer);

  const manifestEntry = unpacked.entries.find(
    (e) => !e.isBinary && e.path === "manifest.json"
  );
  if (!manifestEntry || !manifestEntry.content) {
    throw new Error("manifest.json was not found at the root of the archive.");
  }

  let manifest;
  try {
    manifest = JSON.parse(manifestEntry.content);
  } catch (err) {
    throw new Error(`manifest.json contains invalid JSON: ${err.message}`);
  }

  reportProgress(onProgress, "manifest", 25, "Auditing manifest.json and mapping execution contexts...");
  const { contextMap, findings: manifestFindings, manifestSummary } = auditManifest(
    manifest,
    unpacked.entries
  );

  const files = unpacked.entries.map((entry) => {
    const ctxSet = contextMap.get(entry.path);
    const contexts = ctxSet && ctxSet.size > 0 ? [...ctxSet] : ["UNKNOWN"];
    return {
      path: entry.path,
      isBinary: entry.isBinary,
      isWasm: entry.isWasm,
      bytes: entry.bytes,
      compressedBytes: entry.compressedBytes,
      magicHex: entry.magicHex,
      content: entry.content,
      skippedReason: entry.skippedReason,
      contexts,
      parseMode: entry.isBinary ? "binary" : "non-js",
      sinks: [],
    };
  });

  const fileByPath = new Map(files.map((f) => [f.path, f]));
  const findings = [...manifestFindings];
  const endpoints = [];
  const urls = [];
  const allDynamicContexts = [];

  // Flag any WebAssembly payloads in the binary inventory
  let wasmFiles = 0;
  let binaryFiles = 0;
  let textFiles = 0;

  for (const file of files) {
    if (file.isBinary) {
      binaryFiles += 1;
      if (file.isWasm) {
        wasmFiles += 1;
        findings.push({
          severity: "MEDIUM",
          ruleId: "BINARY_WASM_PRESENT",
          file: file.path,
          line: 1,
          context: file.contexts[0] ?? "UNKNOWN",
          message: `Compiled WebAssembly binary detected (${(file.bytes / 1024).toFixed(1)} KB); inspect loader and host imports manually.`,
        });
      }
    } else {
      textFiles += 1;
    }
  }

  const jsFiles = files.filter((f) => !f.isBinary && JS_EXT_RE.test(f.path));
  let jsFilesParsed = 0;
  let looseFallbacks = 0;
  let skippedOversizedJs = 0;

  for (let i = 0; i < jsFiles.length; i++) {
    const file = jsFiles[i];
    const pct = 30 + Math.round(((i + 1) / Math.max(jsFiles.length, 1)) * 55);
    reportProgress(onProgress, "analyze", pct, `Scanning ${file.path}...`);

    if (file.bytes > MAX_AUTO_AST_BYTES || file.skippedReason) {
      file.parseMode = "skipped-size";
      skippedOversizedJs += 1;
      findings.push({
        severity: "LOW",
        ruleId: "JS_SKIPPED_OVERSIZED",
        file: file.path,
        line: 1,
        context: file.contexts[0] ?? "UNKNOWN",
        message: `Skipped automatic AST scan because file exceeds 2 MB (${(file.bytes / 1024 / 1024).toFixed(2)} MB).`,
      });
      continue;
    }

    const res = analyzeJavaScriptFile(file.path, file.content ?? "", file.contexts[0] ?? "UNKNOWN");
    jsFilesParsed += 1;
    file.parseMode = res.parseMode;
    file.sinks = res.sinks;

    if (res.parseMode === "loose") {
      looseFallbacks += 1;
    }

    endpoints.push(...res.endpoints);
    findings.push(...res.findings);
    urls.push(...res.urls);
    allDynamicContexts.push(...res.dynamicContexts);

    if (yieldToMain) {
      await yieldTick();
    }
  }

  // Apply dynamically discovered contexts (executeScript & offscreen.createDocument)
  for (const dyn of allDynamicContexts) {
    const target = fileByPath.get(dyn.file);
    if (!target) continue;

    if (!target.contexts.includes(dyn.context)) {
      target.contexts = target.contexts.filter((c) => c !== "UNKNOWN");
      target.contexts.push(dyn.context);
    }

    if (dyn.isHtml && !target.isBinary && target.content) {
      const offscreenSet = new Set([dyn.context]);
      const extraMap = new Map();
      propagateHtmlScriptContexts(target.path, target.content, offscreenSet, extraMap);
      for (const [scriptPath, scriptCtxs] of extraMap.entries()) {
        const scriptFile = fileByPath.get(scriptPath);
        if (!scriptFile) continue;
        for (const ctx of scriptCtxs) {
          if (!scriptFile.contexts.includes(ctx)) {
            scriptFile.contexts = scriptFile.contexts.filter((c) => c !== "UNKNOWN");
            scriptFile.contexts.push(ctx);
          }
        }
      }
    }
  }

  // Refresh endpoint, finding, and URL primary contexts after dynamic propagation
  const primaryContextByPath = new Map(
    files.map((f) => [f.path, f.contexts[0] ?? "UNKNOWN"])
  );

  for (const ep of endpoints) {
    ep.context = primaryContextByPath.get(ep.file) ?? ep.context;
  }
  for (const item of findings) {
    if (item.file !== "manifest.json") {
      item.context = primaryContextByPath.get(item.file) ?? item.context;
    }
  }
  for (const u of urls) {
    u.context = primaryContextByPath.get(u.file) ?? u.context;
  }

  reportProgress(onProgress, "link", 92, "Linking cross-context flows and ranking risks...");
  const flows = linkCrossContextFlows(endpoints);

  findings.sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  const normalizedFindings = findings.map((f, index) => ({
    id: `finding-${index + 1}`,
    ...f,
  }));

  reportProgress(onProgress, "done", 100, "Analysis complete.");

  return {
    schemaVersion: "0.1.0",
    runtime: yieldToMain ? "main-thread-fallback" : "worker",
    metadata: {
      fileName,
      format: unpacked.format,
      sha256: unpacked.sha256,
      packageBytes: unpacked.packageBytes,
      ...manifestSummary,
    },
    manifest,
    files,
    endpoints,
    flows,
    findings: normalizedFindings,
    urls,
    stats: {
      totalEntries: files.length,
      textFiles,
      binaryFiles,
      wasmFiles,
      jsFilesParsed,
      looseFallbacks,
      skippedOversizedJs,
      durationMs: Math.round(performance.now() - start),
    },
  };
}