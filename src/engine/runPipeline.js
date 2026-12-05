import { unpackCrx, prepareFolderEntries } from "./crxUnpacker.js";
import {
  parseAndFormatManifest,
  auditManifest,
  propagateHtmlScriptContexts,
} from "./manifestAuditor.js";
import {
  detectRepeatedChunkPaths,
  parseIgnoreGlobs,
  classifyFile,
  assignPriorityGroup,
} from "./vendorAndEntropy.js";
import { analyzeJavaScriptFile, extractUrlsFromCss } from "./astAnalyzer.js";
import { linkCrossContextFlows } from "./flowLinker.js";

const JS_EXT_RE = /\.(js|mjs|cjs)$/i;
const CSS_EXT_RE = /\.css$/i;
const MAX_AUTO_AST_BYTES = 2.5 * 1024 * 1024; // 2.5 MB Tier-3 auto-AST cap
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
 * Pure, UI-free v0.2 analysis pipeline.
 * Accepts either an archive ArrayBuffer (.crx/.zip) or `{ kind: "folder", folderName, entries }`.
 */
export async function runPipeline(input, options = {}) {
  const {
    fileName = "package.crx",
    ignoreGlobs = "",
    onProgress = null,
    yieldToMain = false,
  } = options;
  const start = performance.now();

  const isFolderInput = Boolean(
    input && typeof input === "object" && input.kind === "folder" && Array.isArray(input.entries)
  );
  const resolvedFileName = isFolderInput ? input.folderName || fileName : fileName;

  reportProgress(
    onProgress,
    "unpack",
    10,
    isFolderInput
      ? "Preparing unpacked folder entries and computing fingerprint..."
      : "Unpacking archive and computing SHA-256..."
  );

  const unpacked = isFolderInput
    ? await prepareFolderEntries(input.entries)
    : await unpackCrx(input);

  reportProgress(onProgress, "manifest", 22, "Auditing manifest.json and mapping execution contexts...");

  const manifestEntry = unpacked.entries.find(
    (e) => !e.isBinary && e.path === "manifest.json"
  );

  let manifest = {};
  let manifestFormattedText = "";
  let manifestParseStatus = "missing";
  const preManifestFindings = [];

  if (!manifestEntry || manifestEntry.content === null) {
    preManifestFindings.push({
      severity: "HIGH",
      ruleId: "MANIFEST_MISSING",
      file: "manifest.json",
      line: 1,
      context: "SW",
      message: "manifest.json was not found at the package root; continuing file-level inspection.",
    });
  } else {
    const parsedManifest = parseAndFormatManifest(manifestEntry.content);
    manifest = parsedManifest.manifest;
    manifestFormattedText = parsedManifest.formattedContent;
    manifestParseStatus = parsedManifest.parseStatus;

    if (parsedManifest.parseStatus === "strict" || parsedManifest.parseStatus === "relaxed") {
      manifestEntry.rawContent = manifestEntry.content;
      manifestEntry.content = parsedManifest.formattedContent;
    }

    if (parsedManifest.parseStatus === "relaxed") {
      preManifestFindings.push({
        severity: "MEDIUM",
        ruleId: "MANIFEST_RELAXED_JSON",
        file: "manifest.json",
        line: 1,
        context: "SW",
        message: `manifest.json required comment/trailing-comma tolerance to parse (${parsedManifest.parseError}).`,
      });
    } else if (parsedManifest.parseStatus === "failed") {
      preManifestFindings.push({
        severity: "HIGH",
        ruleId: "MANIFEST_PARSE_ERROR",
        file: "manifest.json",
        line: 1,
        context: "SW",
        message: `manifest.json could not be parsed as JSON (${parsedManifest.parseError}); continuing file inspection.`,
      });
    }
  }

  const { contextMap, findings: manifestFindings, manifestSummary } = auditManifest(
    manifest,
    unpacked.entries,
    manifestFormattedText
  );

  reportProgress(onProgress, "classify", 30, "Fingerprinting vendor bundles, locales, entropy, and Trojan APIs...");

  const allPaths = unpacked.entries.map((e) => e.path);
  const repeatedChunkPaths = detectRepeatedChunkPaths(allPaths);
  const compiledGlobs = parseIgnoreGlobs(ignoreGlobs);
  const dnrRuleSet = new Set(manifestSummary.dnrRulePaths ?? []);

  const files = unpacked.entries.map((entry) => {
    const ctxSet = contextMap.get(entry.path);
    const contexts = ctxSet && ctxSet.size > 0 ? [...ctxSet] : ["UNKNOWN"];
    const classification = classifyFile(entry, {
      repeatedChunkPaths,
      compiledGlobs,
    });

    const fileObj = {
      path: entry.path,
      isBinary: entry.isBinary,
      isWasm: entry.isWasm,
      bytes: entry.bytes,
      compressedBytes: entry.compressedBytes,
      magicHex: entry.magicHex,
      content: entry.content,
      rawContent: entry.rawContent ?? null,
      skippedReason: entry.skippedReason,
      contexts,
      parseMode: entry.isBinary ? "binary" : "non-js",
      sinks: [],
      ...classification,
      priorityGroup: "noise_assets",
    };

    fileObj.priorityGroup = assignPriorityGroup(fileObj, dnrRuleSet);
    return fileObj;
  });

  const fileByPath = new Map(files.map((f) => [f.path, f]));
  const findings = [...preManifestFindings, ...manifestFindings];
  const endpoints = [];
  const urls = [];
  const cssUrls = [];
  const allDynamicContexts = [];

  let wasmFiles = 0;
  let binaryFiles = 0;
  let textFiles = 0;
  let vendorFiles = 0;
  let localeFiles = 0;
  let trojanVendorFiles = 0;
  let obfuscatedFiles = 0;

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
      continue;
    }

    textFiles += 1;
    if (file.isVendor) vendorFiles += 1;
    if (file.isLocale) localeFiles += 1;

    if (file.hasTrojanApi) {
      trojanVendorFiles += 1;
      findings.push({
        severity: "HIGH",
        ruleId: "TROJAN_VENDOR_API",
        file: file.path,
        line: 1,
        context: file.contexts[0] ?? "UNKNOWN",
        message: `Skipped ${file.noiseReason || "vendor/locale"} JS file references active privileged APIs (${file.trojanMatches.join(", ")}).`,
      });
    }

    if (
      JS_EXT_RE.test(file.path) &&
      !file.isVendor &&
      !file.isLocale &&
      !file.isMeta &&
      (file.isObfuscated || file.highEntropy)
    ) {
      obfuscatedFiles += 1;
      const details = [];
      if (file.highEntropy) details.push(`entropy=${file.entropy}`);
      if (file.isObfuscated) details.push(...file.obfuscationReasons);
      findings.push({
        severity: "MEDIUM",
        ruleId: "OBFUSCATED_OR_HIGH_ENTROPY",
        file: file.path,
        line: 1,
        context: file.contexts[0] ?? "UNKNOWN",
        message: `Potential obfuscated or packed script (${details.join(", ")}).`,
      });
    }

    if (CSS_EXT_RE.test(file.path) && file.content) {
      const foundCssUrls = extractUrlsFromCss(
        file.path,
        file.content,
        file.contexts[0] ?? "UNKNOWN"
      );
      if (foundCssUrls.length > 0) {
        cssUrls.push(...foundCssUrls);
      }
    }
  }

  const jsFiles = files.filter((f) => !f.isBinary && JS_EXT_RE.test(f.path));
  let jsFilesParsed = 0;
  let looseFallbacks = 0;
  let skippedOversizedJs = 0;
  let skippedVendorJs = 0;

  for (let i = 0; i < jsFiles.length; i++) {
    const file = jsFiles[i];
    const pct = 34 + Math.round(((i + 1) / Math.max(jsFiles.length, 1)) * 54);
    reportProgress(onProgress, "analyze", pct, `Scanning ${file.path}...`);

    if (file.isVendor || file.isLocale || file.isMeta || file.isIgnoredByGlob) {
      file.parseMode = file.isVendor ? "skipped-vendor" : "skipped-noise";
      skippedVendorJs += 1;
      continue;
    }

    if (file.bytes > MAX_AUTO_AST_BYTES || file.skippedReason) {
      file.parseMode = "skipped-size";
      skippedOversizedJs += 1;
      findings.push({
        severity: "LOW",
        ruleId: "JS_SKIPPED_OVERSIZED",
        file: file.path,
        line: 1,
        context: file.contexts[0] ?? "UNKNOWN",
        message: `Skipped automatic AST scan because file exceeds 2.5 MB (${(file.bytes / 1024 / 1024).toFixed(2)} MB).`,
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
  for (const u of cssUrls) {
    u.context = primaryContextByPath.get(u.file) ?? u.context;
  }

  // Finalize manifest entrypoint cross-check status (INCLUDED / SKIPPED / MISSING)
  const manifestEntrypoints = (manifestSummary.manifestEntrypoints ?? []).map((ep) => {
    const f = fileByPath.get(ep.path);
    if (!f) {
      return { ...ep, status: "MISSING" };
    }
    const isSkipped =
      f.isBinary ||
      f.isVendor ||
      f.isLocale ||
      f.isMeta ||
      f.isIgnoredByGlob ||
      f.parseMode === "skipped-size" ||
      Boolean(f.skippedReason);
    return {
      ...ep,
      status: isSkipped ? "SKIPPED" : "INCLUDED",
    };
  });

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
    schemaVersion: "0.2.0",
    runtime: yieldToMain ? "main-thread-fallback" : "worker",
    metadata: {
      fileName: resolvedFileName,
      format: unpacked.format,
      sha256: unpacked.sha256,
      packageBytes: unpacked.packageBytes,
      strippedWrapperDir: unpacked.strippedWrapperDir,
      manifestParseStatus,
      ...manifestSummary,
      manifestEntrypoints,
    },
    manifest,
    files,
    endpoints,
    flows,
    findings: normalizedFindings,
    urls,
    cssUrls,
    stats: {
      totalEntries: files.length,
      textFiles,
      binaryFiles,
      wasmFiles,
      vendorFiles,
      localeFiles,
      trojanVendorFiles,
      obfuscatedFiles,
      jsFilesParsed,
      looseFallbacks,
      skippedOversizedJs,
      skippedVendorJs,
      cssUrlCount: cssUrls.length,
      durationMs: Math.round(performance.now() - start),
    },
  };
}