import {
  unpackCrx,
  prepareFolderEntries,
  deriveExtensionIdFromBase64Key,
} from "./crxUnpacker.js";
import {
  parseAndFormatManifest,
  auditManifest,
  auditDnrRulesets,
  propagateHtmlScriptContexts,
  sortContextsByPrecedence,
} from "./manifestAuditor.js";
import {
  detectRepeatedChunkPaths,
  parseIgnoreGlobs,
  classifyFile,
  assignPriorityGroup,
} from "./vendorAndEntropy.js";
import {
  isMinifiedJs,
  lightFormatJs,
  normalizeJavaScriptTier1A,
  formatJson,
  formatHtmlOrCss,
} from "./astNormalizer.js";
import { analyzeJavaScriptFile, extractUrlsFromCss } from "./astAnalyzer.js";
import { linkCrossContextFlowsWithStats } from "./flowLinker.js";
import { computePermissionUsageCounts } from "./permissionApiMap.js";

export const FORMAT_TIER_LIMITS = {
  TIER_1A_MAX_BYTES: 350 * 1024,             // <= 350 KB: full AST deobfuscate + astring
  TIER_1A_CUMULATIVE_CAP: 1.5 * 1024 * 1024, // 1.5 MB total Tier-1A budget per package
  TIER_1B_MAX_BYTES: 1.2 * 1024 * 1024,      // 350 KB - 1.2 MB: fast lightFormatJs + single Acorn parse
  TIER_2_MAX_BYTES: 2.5 * 1024 * 1024,       // 1.2 MB - 2.5 MB: single-pass raw Acorn + on-demand format
  TIER_2_SW_MAX_BYTES: 4 * 1024 * 1024,      // Selective 4 MB auto-AST cap for SW / manifest entrypoints
};

const JS_EXT_RE = /\.(js|mjs|cjs)$/i;
const CSS_EXT_RE = /\.css$/i;
const JSON_EXT_RE = /\.json$/i;
const HTML_EXT_RE = /\.html?$/i;
const SVG_EXT_RE = /\.svg$/i;
const SVG_ACTIVE_CONTENT_RE = new RegExp(
  "<scr" +
    "ipt\\b|<foreignObject\\b|\\bon(?:load|error|click|mouseover|focus|animationstart)\\s*=|javascript\\s*:",
  "i"
);
const HIDDEN_UNICODE_RE =
  /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\uFEFF]/g;
const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

const BASE_FINDING_RULES = new Set([
  "MANIFEST_MISSING",
  "MANIFEST_RELAXED_JSON",
  "MANIFEST_PARSE_ERROR",
  "MANIFEST_DEBUGGER_OR_PROXY",
  "MANIFEST_SETTINGS_OVERRIDE",
  "MANIFEST_BROAD_EXTERNALLY_CONNECTABLE",
  "MANIFEST_HIGH_PRIV_HOST_COMBO",
  "MANIFEST_BROAD_OPTIONAL_HOSTS",
  "MANIFEST_UNSAFE_CSP",
  "MANIFEST_MAIN_WORLD_CS",
  "MANIFEST_SANDBOX_PAGES",
  "MANIFEST_BROAD_WAR",
  "MANIFEST_MV2_LEGACY",
  "MANIFEST_MISSING_ENTRYPOINT",
  "DNR_PARSE_ERROR",
  "DNR_BINARY_RULESET",
  "DNR_SECURITY_HEADER_STRIP",
  "DNR_AUTH_HEADER_TAMPER",
  "DNR_BROAD_REDIRECT",
  "DNR_BROAD_RULE",
  "BINARY_WASM_PRESENT",
  "TROJAN_VENDOR_API",
  "OBFUSCATED_OR_HIGH_ENTROPY",
  "SVG_ACTIVE_CONTENT",
  "HIDDEN_UNICODE_BIDI",
]);

function yieldTick() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function reportProgress(onProgress, stage, percent, detail) {
  if (typeof onProgress === "function") {
    onProgress({ stage, percent, detail });
  }
}

function countDeobfTransforms(stats) {
  if (!stats || typeof stats !== "object") return 0;
  return (
    (stats.foldedConcats ?? 0) +
    (stats.decodedEscapes ?? 0) +
    (stats.decodedAtob ?? 0) +
    (stats.decodedCharCode ?? 0) +
    (stats.unwrappedProps ?? 0)
  );
}

function scanHiddenUnicode(text) {
  if (typeof text !== "string" || text.length === 0) return null;
  HIDDEN_UNICODE_RE.lastIndex = 0;

  let count = 0;
  let firstIndex = -1;
  let hasBidi = false;
  const codepoints = new Set();
  let match;

  while ((match = HIDDEN_UNICODE_RE.exec(text)) !== null) {
    const idx = match.index;
    const cp = text.charCodeAt(idx);
    // Ignore leading UTF-8 BOM at offset 0; flag only mid-file U+FEFF
    if (cp === 0xfeff && idx === 0) continue;

    count += 1;
    if (firstIndex === -1) firstIndex = idx;
    if (
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0x200e ||
      cp === 0x200f ||
      cp === 0x061c
    ) {
      hasBidi = true;
    }
    codepoints.add(`U+${cp.toString(16).toUpperCase().padStart(4, "0")}`);
  }

  if (count === 0) return null;

  let firstLine = 1;
  for (let i = 0; i < firstIndex; i++) {
    if (text.charCodeAt(i) === 10) firstLine += 1;
  }

  return {
    count,
    firstLine,
    hasBidi,
    codepoints: [...codepoints].sort(),
  };
}

function computeStatsFromFiles(
  files,
  cssUrls,
  dnrSummary,
  durationMs,
  omittedWildcardFlows = 0
) {
  let textFiles = 0;
  let binaryFiles = 0;
  let wasmFiles = 0;
  let vendorFiles = 0;
  let localeFiles = 0;
  let trojanVendorFiles = 0;
  let obfuscatedFiles = 0;
  let jsFilesParsed = 0;
  let looseFallbacks = 0;
  let skippedOversizedJs = 0;
  let skippedVendorJs = 0;
  let tier1AFiles = 0;
  let tier1BFiles = 0;
  let tier2Files = 0;
  let tier3Files = 0;
  let normalizedFiles = 0;
  let forceScannedFiles = 0;

  for (const file of files) {
    if (file.isBinary) {
      binaryFiles += 1;
      if (file.isWasm) wasmFiles += 1;
      continue;
    }

    textFiles += 1;
    if (file.isVendor) vendorFiles += 1;
    if (file.isLocale) localeFiles += 1;
    if (file.hasTrojanApi) trojanVendorFiles += 1;
    if (
      !file.isVendor &&
      !file.isLocale &&
      !file.isMeta &&
      JS_EXT_RE.test(file.path) &&
      (file.isObfuscated || file.highEntropy)
    ) {
      obfuscatedFiles += 1;
    }

    if (file.normalizationMode && file.normalizationMode !== "none") {
      normalizedFiles += 1;
    }
    if (file.forceScanned) {
      forceScannedFiles += 1;
    }

    if (file.formatTier === "1A") tier1AFiles += 1;
    else if (file.formatTier === "1B") tier1BFiles += 1;
    else if (file.formatTier === "2") tier2Files += 1;
    else if (file.formatTier === "3") tier3Files += 1;

    if (JS_EXT_RE.test(file.path)) {
      if (file.parseMode === "strict" || file.parseMode === "loose" || file.parseMode === "regex-fallback") {
        jsFilesParsed += 1;
      }
      if (file.parseMode === "loose") {
        looseFallbacks += 1;
      }
      if (file.parseMode === "skipped-size") {
        skippedOversizedJs += 1;
      }
      if (file.parseMode === "skipped-vendor" || file.parseMode === "skipped-noise") {
        skippedVendorJs += 1;
      }
    }
  }

  return {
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
    tier1AFiles,
    tier1BFiles,
    tier2Files,
    tier3Files,
    normalizedFiles,
    forceScannedFiles,
    cssUrlCount: cssUrls.length,
    dnrRulesets: dnrSummary?.totalRulesets ?? 0,
    dnrTotalRules: dnrSummary?.totalRules ?? 0,
    omittedWildcardFlows,
    durationMs,
  };
}

function applyDynamicContextsToFiles(dynamicContexts, fileByPath) {
  const changedPaths = new Set();

  for (const dyn of dynamicContexts) {
    const target = fileByPath.get(dyn.file);
    if (!target) continue;

    if (!target.contexts.includes(dyn.context)) {
      target.contexts = sortContextsByPrecedence([
        ...target.contexts.filter((c) => c !== "UNKNOWN"),
        dyn.context,
      ]);
      changedPaths.add(target.path);
    }

    if (dyn.isHtml && !target.isBinary && target.content) {
      const offscreenSet = new Set([dyn.context]);
      const extraMap = new Map();
      propagateHtmlScriptContexts(target.path, target.content, offscreenSet, extraMap);
      for (const [scriptPath, scriptCtxs] of extraMap.entries()) {
        const scriptFile = fileByPath.get(scriptPath);
        if (!scriptFile) continue;
        let mutated = false;
        const nextContexts = [...scriptFile.contexts];
        for (const ctx of scriptCtxs) {
          if (!nextContexts.includes(ctx)) {
            nextContexts.push(ctx);
            mutated = true;
          }
        }
        if (mutated) {
          scriptFile.contexts = sortContextsByPrecedence(nextContexts);
          changedPaths.add(scriptFile.path);
        }
      }
    }
  }

  const updatedContextsByPath = [];
  for (const p of changedPaths) {
    const f = fileByPath.get(p);
    if (f) {
      f.contexts = sortContextsByPrecedence(f.contexts);
      updatedContextsByPath.push([p, [...f.contexts]]);
    }
  }
  return updatedContextsByPath;
}

function computeManifestEntrypointsStatus(rawEntrypoints, fileByPath) {
  return (rawEntrypoints ?? []).map((ep) => {
    const f = fileByPath.get(ep.path);
    if (!f) {
      return { ...ep, status: "MISSING" };
    }
    const isSkipped =
      !f.forceScanned &&
      (f.isBinary ||
        (!f.isManifestEntrypoint &&
          (f.isVendor || f.isLocale || f.isMeta || f.isIgnoredByGlob)) ||
        f.parseMode === "skipped-size" ||
        f.parseMode === "skipped-vendor" ||
        f.parseMode === "skipped-noise" ||
        Boolean(f.skippedReason));
    return {
      ...ep,
      status: isSkipped ? "SKIPPED" : "INCLUDED",
    };
  });
}

function sortAndIdFindings(findings) {
  const sorted = [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  return sorted.map((f, index) => ({
    ...f,
    id: `finding-${index + 1}`,
  }));
}

/**
 * Pure, UI-free v0.3 analysis pipeline with MV3 DNR auditing, permission usage counts,
 * manifest-entrypoint vendor override, selective 4 MB SW/entrypoint AST ceiling,
 * 4-tier JS formatting/normalization budgets, and 2-hop multi-hop flow stitching.
 */
export async function runPipeline(input, options = {}) {
  const {
    fileName = "package.crx",
    ignoreGlobs = "",
    onProgress = null,
    onBinaryPreviewMap = null,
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

  if (typeof onBinaryPreviewMap === "function" && unpacked.binaryPreviewMap instanceof Map) {
    onBinaryPreviewMap(unpacked.binaryPreviewMap);
  }

  reportProgress(onProgress, "manifest", 20, "Auditing manifest.json, DNR rulesets, and execution contexts...");

  const unpackedByPath = new Map(unpacked.entries.map((e) => [e.path, e]));
  const manifestEntry = unpacked.entries.find(
    (e) => !e.isBinary && e.path === "manifest.json"
  );

  let manifest = {};
  let manifestFormattedText = "";
  let manifestParseStatus = "missing";
  let manifestWasFormatted = false;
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
      manifestWasFormatted = true;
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

  let extensionId = unpacked.extensionId ?? null;
  let extensionIdSource = unpacked.extensionIdSource ?? null;
  if (!extensionId && typeof manifest?.key === "string" && manifest.key.trim().length > 0) {
    const derivedId = await deriveExtensionIdFromBase64Key(manifest.key);
    if (derivedId) {
      extensionId = derivedId;
      extensionIdSource = "manifest-key";
    }
  }

  const {
    contextMap,
    findings: manifestFindings,
    manifestSummary,
    manifestDeclaredPaths,
  } = auditManifest(manifest, unpacked.entries, manifestFormattedText);

  const {
    findings: dnrFindings,
    formattedPaths: dnrFormattedPaths,
    dnrSummary,
  } = auditDnrRulesets(manifestSummary.dnrRulePaths, unpackedByPath);

  reportProgress(onProgress, "classify", 28, "Fingerprinting vendor bundles, locales, entropy, and Trojan APIs...");

  const allPaths = unpacked.entries.map((e) => e.path);
  const repeatedChunkPaths = detectRepeatedChunkPaths(allPaths);
  const compiledGlobs = parseIgnoreGlobs(ignoreGlobs);
  const dnrRuleSet = new Set(manifestSummary.dnrRulePaths ?? []);

  const files = unpacked.entries.map((entry) => {
    const ctxSet = contextMap.get(entry.path);
    const contexts =
      ctxSet && ctxSet.size > 0 ? sortContextsByPrecedence(ctxSet) : ["UNKNOWN"];
    const classification = classifyFile(entry, {
      repeatedChunkPaths,
      compiledGlobs,
    });

    const isJs = !entry.isBinary && JS_EXT_RE.test(entry.path);
    const isPreFormattedJson =
      (entry.path === "manifest.json" && manifestWasFormatted) ||
      dnrFormattedPaths.has(entry.path);
    const isManifestEntrypoint = Boolean(manifestDeclaredPaths?.has(entry.path));

    const fileObj = {
      path: entry.path,
      isBinary: entry.isBinary,
      isWasm: entry.isWasm,
      bytes: entry.bytes,
      compressedBytes: entry.compressedBytes,
      magicHex: entry.magicHex,
      wasmMeta: entry.wasmMeta ?? null,
      sha256: entry.sha256 ?? null,
      content: entry.content,
      rawContent: entry.rawContent ?? null,
      skippedReason: entry.skippedReason,
      contexts,
      isManifestEntrypoint,
      parseMode: entry.isBinary ? "binary" : "non-js",
      formatTier: entry.isBinary ? "binary" : isJs ? "3" : "non-js",
      normalizationMode: isPreFormattedJson ? "json-pretty" : "none",
      deobfuscationStats: null,
      isMinified: isJs ? isMinifiedJs(entry.content ?? "") : false,
      forceScanned: false,
      sinks: [],
      ...classification,
      hasTrojanApi: isManifestEntrypoint ? false : classification.hasTrojanApi,
      trojanMatches: isManifestEntrypoint ? [] : classification.trojanMatches,
      priorityGroup: "noise_assets",
    };

    fileObj.priorityGroup = assignPriorityGroup(fileObj, dnrRuleSet);
    return fileObj;
  });

  const fileByPath = new Map(files.map((f) => [f.path, f]));
  const findings = [...preManifestFindings, ...manifestFindings, ...dnrFindings];
  const endpoints = [];
  const urls = [];
  const cssUrls = [];
  const allDynamicContexts = [];

  for (const file of files) {
    if (file.isBinary) {
      if (file.isWasm) {
        const wasmDetail = file.wasmMeta?.ok
          ? `, ${file.wasmMeta.importCount} imports, ${file.wasmMeta.exportCount} exports`
          : "";
        findings.push({
          severity: "MEDIUM",
          ruleId: "BINARY_WASM_PRESENT",
          file: file.path,
          line: 1,
          context: file.contexts[0] ?? "UNKNOWN",
          message: `Compiled WebAssembly binary detected (${(file.bytes / 1024).toFixed(1)} KB${wasmDetail}); inspect loader and host imports manually.`,
        });
      }
      continue;
    }

    if (file.hasTrojanApi && !file.isManifestEntrypoint) {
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

    if (SVG_EXT_RE.test(file.path) && file.content) {
      const svgMatch = SVG_ACTIVE_CONTENT_RE.exec(file.content);
      if (svgMatch) {
        let line = 1;
        for (let idx = 0; idx < svgMatch.index; idx++) {
          if (file.content.charCodeAt(idx) === 10) line += 1;
        }
        findings.push({
          severity: "HIGH",
          ruleId: "SVG_ACTIVE_CONTENT",
          file: file.path,
          line,
          context: file.contexts[0] ?? "UNKNOWN",
          message: `SVG contains active markup ("${svgMatch[0].trim()}") — inspect for embedded script or XSS risk.`,
        });
      }
    }
  }

  const jsFiles = files.filter((f) => !f.isBinary && JS_EXT_RE.test(f.path));
  let tier1ACumulativeBytes = 0;

  for (let i = 0; i < jsFiles.length; i++) {
    const file = jsFiles[i];
    const pct = 32 + Math.round(((i + 1) / Math.max(jsFiles.length, 1)) * 54);
    reportProgress(onProgress, "analyze", pct, `Analyzing ${file.path}...`);

    if (
      !file.isManifestEntrypoint &&
      (file.isVendor || file.isLocale || file.isMeta || file.isIgnoredByGlob)
    ) {
      file.formatTier = "3";
      file.parseMode = file.isVendor ? "skipped-vendor" : "skipped-noise";
      file.normalizationMode = "none";
      continue;
    }

    const isElevatedEntrypoint =
      file.contexts.includes("SW") || file.isManifestEntrypoint;
    const maxAutoAstBytes = isElevatedEntrypoint
      ? FORMAT_TIER_LIMITS.TIER_2_SW_MAX_BYTES
      : FORMAT_TIER_LIMITS.TIER_2_MAX_BYTES;

    if (file.bytes > maxAutoAstBytes || file.skippedReason) {
      file.formatTier = "3";
      file.parseMode = "skipped-size";
      file.normalizationMode = "none";
      const limitLabel = isElevatedEntrypoint ? "4 MB" : "2.5 MB";
      findings.push({
        severity: "LOW",
        ruleId: "JS_SKIPPED_OVERSIZED",
        file: file.path,
        line: 1,
        context: file.contexts[0] ?? "UNKNOWN",
        message: `Skipped automatic AST scan because file exceeds ${limitLabel} (${(file.bytes / 1024 / 1024).toFixed(2)} MB).`,
      });
      continue;
    }

    const rawSource = file.content ?? "";

    if (
      file.bytes <= FORMAT_TIER_LIMITS.TIER_1A_MAX_BYTES &&
      tier1ACumulativeBytes + file.bytes <= FORMAT_TIER_LIMITS.TIER_1A_CUMULATIVE_CAP
    ) {
      file.formatTier = "1A";
      tier1ACumulativeBytes += file.bytes;

      const norm = normalizeJavaScriptTier1A(rawSource);
      const transformCount = countDeobfTransforms(norm.stats);

      if (norm.ok && norm.content !== null && (file.isMinified || transformCount > 0)) {
        file.rawContent = rawSource;
        file.content = norm.content;
        file.normalizationMode = "ast-astring";
        file.deobfuscationStats = norm.stats;
      } else if (!norm.ok && file.isMinified) {
        file.rawContent = rawSource;
        file.content = lightFormatJs(rawSource);
        file.normalizationMode = "light-format";
        file.deobfuscationStats = null;
      } else {
        file.normalizationMode = "none";
        file.deobfuscationStats = null;
      }
    } else if (file.bytes <= FORMAT_TIER_LIMITS.TIER_1B_MAX_BYTES) {
      file.formatTier = "1B";
      if (file.isMinified) {
        file.rawContent = rawSource;
        file.content = lightFormatJs(rawSource);
        file.normalizationMode = "light-format";
      } else {
        file.normalizationMode = "none";
      }
    } else {
      file.formatTier = "2";
      file.normalizationMode = "none";
    }

    const res = analyzeJavaScriptFile(file.path, file.content ?? "", file.contexts[0] ?? "UNKNOWN");
    file.parseMode = res.parseMode;
    file.sinks = res.sinks;

    endpoints.push(...res.endpoints);
    findings.push(...res.findings);
    urls.push(...res.urls);
    allDynamicContexts.push(...res.dynamicContexts);

    if (yieldToMain) {
      await yieldTick();
    }
  }

  for (const file of files) {
    if (file.isBinary) continue;
    const isManifestFile = file.path === "manifest.json";
    if (!isManifestFile && (file.isVendor || file.isLocale || file.isMeta)) continue;

    const hit =
      scanHiddenUnicode(file.content) ??
      (typeof file.rawContent === "string" ? scanHiddenUnicode(file.rawContent) : null);

    if (hit) {
      findings.push({
        severity: "HIGH",
        ruleId: "HIDDEN_UNICODE_BIDI",
        file: file.path,
        line: hit.firstLine,
        context: file.contexts[0] ?? "UNKNOWN",
        message: `Detected ${hit.count} hidden ${
          hit.hasBidi ? "bidirectional/Trojan-Source" : "zero-width"
        } Unicode character${hit.count === 1 ? "" : "s"} (${hit.codepoints.join(", ")}) — inspect for visual spoofing or concealed code.`,
      });
    }
  }

  applyDynamicContextsToFiles(allDynamicContexts, fileByPath);

  for (const file of files) {
    file.contexts = sortContextsByPrecedence(file.contexts);
  }

  const primaryContextByPath = new Map(
    files.map((f) => [f.path, f.contexts[0] ?? "UNKNOWN"])
  );

  for (const ep of endpoints) {
    ep.context = primaryContextByPath.get(ep.file) ?? ep.context;
  }
  for (const item of findings) {
    if (item.file !== "manifest.json" && !dnrRuleSet.has(item.file)) {
      item.context = primaryContextByPath.get(item.file) ?? item.context;
    }
  }
  for (const u of urls) {
    u.context = primaryContextByPath.get(u.file) ?? u.context;
  }
  for (const u of cssUrls) {
    u.context = primaryContextByPath.get(u.file) ?? u.context;
  }

  const manifestEntrypoints = computeManifestEntrypointsStatus(
    manifestSummary.manifestEntrypoints,
    fileByPath
  );

  reportProgress(onProgress, "permissions", 89, "Mapping declared manifest permissions to core JS API usage...");
  const allDeclaredPerms = [
    ...(manifestSummary.permissions ?? []),
    ...(manifestSummary.optionalPermissions ?? []),
  ];
  const permissionUsage = computePermissionUsageCounts(allDeclaredPerms, files, dnrSummary);

  reportProgress(onProgress, "link", 93, "Linking cross-context flows and multi-hop chains...");
  const { flows, flowChains, omittedWildcardFlows } = linkCrossContextFlowsWithStats(endpoints);
  const normalizedFindings = sortAndIdFindings(findings);
  const durationMs = Math.round(performance.now() - start);
  const stats = computeStatsFromFiles(
    files,
    cssUrls,
    dnrSummary,
    durationMs,
    omittedWildcardFlows
  );

  reportProgress(onProgress, "done", 100, "Analysis complete.");

  return {
    schemaVersion: "0.3.0",
    runtime: yieldToMain ? "main-thread-fallback" : "worker",
    metadata: {
      fileName: resolvedFileName,
      format: unpacked.format,
      sha256: unpacked.sha256,
      extensionId,
      extensionIdSource,
      packageBytes: unpacked.packageBytes,
      strippedWrapperDir: unpacked.strippedWrapperDir,
      manifestParseStatus,
      ...manifestSummary,
      manifestEntrypoints,
      dnrSummary,
      permissionUsage,
    },
    manifest,
    files,
    endpoints,
    flows,
    flowChains,
    findings: normalizedFindings,
    urls,
    cssUrls,
    stats,
  };
}

/**
 * Builds the stateful worker / fallback cache from an AnalysisReport so single-file
 * mutations (NORMALIZE_FILE, FORCE_SCAN_FILE) and global search never re-unpack the package.
 */
export function createPackageCacheFromReport(report, binaryPreviewMap = null) {
  const filesByPath = new Map();
  const fileOrder = [];

  for (const file of report.files ?? []) {
    filesByPath.set(file.path, file);
    fileOrder.push(file.path);
  }

  const baseFindings = [];
  const astFindingsByFile = new Map();

  for (const item of report.findings ?? []) {
    if (BASE_FINDING_RULES.has(item.ruleId)) {
      baseFindings.push(item);
    } else {
      if (!astFindingsByFile.has(item.file)) astFindingsByFile.set(item.file, []);
      astFindingsByFile.get(item.file).push(item);
    }
  }

  const endpointsByFile = new Map();
  for (const ep of report.endpoints ?? []) {
    if (!endpointsByFile.has(ep.file)) endpointsByFile.set(ep.file, []);
    endpointsByFile.get(ep.file).push(ep);
  }

  const urlsByFile = new Map();
  for (const u of report.urls ?? []) {
    if (!urlsByFile.has(u.file)) urlsByFile.set(u.file, []);
    urlsByFile.get(u.file).push(u);
  }

  const cssUrlsByFile = new Map();
  for (const u of report.cssUrls ?? []) {
    if (!cssUrlsByFile.has(u.file)) cssUrlsByFile.set(u.file, []);
    cssUrlsByFile.get(u.file).push(u);
  }

  return {
    metadata: report.metadata,
    manifest: report.manifest,
    runtime: report.runtime,
    durationMs: report.stats?.durationMs ?? 0,
    filesByPath,
    fileOrder,
    baseFindings,
    astFindingsByFile,
    endpointsByFile,
    urlsByFile,
    cssUrlsByFile,
    pendingDynamicContexts: [],
    binaryPreviewMap: binaryPreviewMap instanceof Map ? binaryPreviewMap : new Map(),
  };
}

/**
 * On-demand single-file normalization / formatting and AST re-scan.
 * `mode`: "auto" | "light" | "deep-ast" (for JS); JSON/HTML/CSS formatted automatically.
 */
export function normalizeAndRescanFile(fileObj, mode = "auto") {
  if (!fileObj) {
    throw new Error("Target file not found in active package cache.");
  }
  if (fileObj.isBinary) {
    throw new Error("Binary assets cannot be formatted.");
  }
  if (fileObj.skippedReason === "exceeds_single_text_limit" && !fileObj.content && !fileObj.rawContent) {
    throw new Error("File exceeded the 5 MB unpack cap and was not inflated.");
  }

  const source =
    fileObj.rawContent !== null && fileObj.rawContent !== undefined
      ? fileObj.rawContent
      : fileObj.content ?? "";

  let warning = null;

  if (JS_EXT_RE.test(fileObj.path)) {
    const wantDeepAst =
      mode === "deep-ast" ||
      (mode === "auto" && fileObj.bytes <= FORMAT_TIER_LIMITS.TIER_1A_MAX_BYTES);

    if (wantDeepAst) {
      const norm = normalizeJavaScriptTier1A(source);
      if (norm.ok && norm.content !== null) {
        const transformCount = countDeobfTransforms(norm.stats);
        if (transformCount === 0 && !fileObj.isMinified && fileObj.normalizationMode === "none") {
          fileObj.deobfuscationStats = norm.stats;
          warning = "AST deobfuscation checked file: 0 obfuscated expressions found (original formatting kept).";
        } else {
          fileObj.rawContent = source;
          fileObj.content = norm.content;
          fileObj.normalizationMode = "ast-astring";
          fileObj.deobfuscationStats = norm.stats;
          if (transformCount === 0) {
            warning = "Formatted via AST (0 obfuscated expressions found).";
          }
        }
      } else {
        fileObj.rawContent = source;
        fileObj.content = lightFormatJs(source);
        fileObj.normalizationMode = "light-format";
        fileObj.deobfuscationStats = null;
        warning = `Strict AST deobfuscation fell back to fast lexer formatting (${norm.error}).`;
      }
    } else {
      fileObj.rawContent = source;
      fileObj.content = lightFormatJs(source);
      fileObj.normalizationMode = "light-format";
      fileObj.deobfuscationStats = null;
    }

    const astResult = analyzeJavaScriptFile(
      fileObj.path,
      fileObj.content ?? "",
      fileObj.contexts[0] ?? "UNKNOWN"
    );
    fileObj.parseMode = astResult.parseMode;
    fileObj.sinks = astResult.sinks;

    if (fileObj.formatTier === "3") {
      fileObj.forceScanned = true;
    }

    return {
      file: fileObj,
      astResult,
      cssUrls: null,
      warning,
    };
  }

  if (JSON_EXT_RE.test(fileObj.path)) {
    const formatted = formatJson(source);
    if (!formatted.ok) {
      throw new Error(`Could not format JSON: ${formatted.error}`);
    }
    fileObj.rawContent = source;
    fileObj.content = formatted.content;
    fileObj.normalizationMode = "json-pretty";
    return {
      file: fileObj,
      astResult: null,
      cssUrls: null,
      warning: null,
    };
  }

  if (HTML_EXT_RE.test(fileObj.path) || CSS_EXT_RE.test(fileObj.path)) {
    const formatted = formatHtmlOrCss(fileObj.path, source);
    if (!formatted.ok) {
      throw new Error(formatted.error || "Failed to format file.");
    }
    fileObj.rawContent = source;
    fileObj.content = formatted.content;
    fileObj.normalizationMode = formatted.mode;

    const updatedCssUrls = CSS_EXT_RE.test(fileObj.path)
      ? extractUrlsFromCss(fileObj.path, fileObj.content, fileObj.contexts[0] ?? "UNKNOWN")
      : null;

    return {
      file: fileObj,
      astResult: null,
      cssUrls: updatedCssUrls,
      warning: null,
    };
  }

  return {
    file: fileObj,
    astResult: null,
    cssUrls: null,
    warning: "Formatting is supported for JavaScript, JSON, HTML, and CSS files.",
  };
}

/**
 * Forces an AST scan (with optional fast lightFormatJs first) on a skipped Tier-3,
 * vendor, locale, or oversized JS file.
 */
export function forceScanFile(fileObj, options = {}) {
  const { formatFirst = true } = options;

  if (!fileObj) {
    throw new Error("Target file not found in active package cache.");
  }
  if (fileObj.isBinary) {
    throw new Error("Binary assets cannot be AST-scanned.");
  }
  if (!JS_EXT_RE.test(fileObj.path)) {
    throw new Error("Force AST scan applies only to JavaScript files.");
  }
  if (fileObj.skippedReason === "exceeds_single_text_limit" && !fileObj.content && !fileObj.rawContent) {
    throw new Error("File exceeded the 5 MB unpack cap and was not inflated.");
  }

  const source =
    fileObj.rawContent !== null && fileObj.rawContent !== undefined
      ? fileObj.rawContent
      : fileObj.content ?? "";

  if (formatFirst && fileObj.normalizationMode === "none" && isMinifiedJs(source)) {
    fileObj.rawContent = source;
    fileObj.content = lightFormatJs(source);
    fileObj.normalizationMode = "light-format";
  }

  const astResult = analyzeJavaScriptFile(
    fileObj.path,
    fileObj.content ?? "",
    fileObj.contexts[0] ?? "UNKNOWN"
  );

  fileObj.parseMode = astResult.parseMode;
  fileObj.sinks = astResult.sinks;
  fileObj.forceScanned = true;

  return {
    file: fileObj,
    astResult,
    warning: null,
  };
}

/**
 * Recomputes package-wide flows, flowChains, findings, urls, cssUrls, permissionUsage,
 * manifestEntrypoints, and stats directly from the stateful cache.
 */
export function rebuildDerivedPackageData(cache) {
  const files = cache.fileOrder
    .map((p) => cache.filesByPath.get(p))
    .filter(Boolean);

  const dnrRuleSet = new Set(cache.metadata?.dnrRulePaths ?? []);

  const updatedContextsByPath =
    cache.pendingDynamicContexts.length > 0
      ? applyDynamicContextsToFiles(cache.pendingDynamicContexts, cache.filesByPath)
      : [];
  cache.pendingDynamicContexts = [];

  for (const file of files) {
    file.contexts = sortContextsByPrecedence(file.contexts);
  }

  const primaryContextByPath = new Map(
    files.map((f) => [f.path, f.contexts[0] ?? "UNKNOWN"])
  );

  const endpoints = [];
  for (const list of cache.endpointsByFile.values()) {
    for (const ep of list) {
      ep.context = primaryContextByPath.get(ep.file) ?? ep.context;
      endpoints.push(ep);
    }
  }

  const urls = [];
  for (const list of cache.urlsByFile.values()) {
    for (const u of list) {
      u.context = primaryContextByPath.get(u.file) ?? u.context;
      urls.push(u);
    }
  }

  const cssUrls = [];
  for (const list of cache.cssUrlsByFile.values()) {
    for (const u of list) {
      u.context = primaryContextByPath.get(u.file) ?? u.context;
      cssUrls.push(u);
    }
  }

  const combinedFindings = [...cache.baseFindings];
  for (const list of cache.astFindingsByFile.values()) {
    for (const item of list) {
      if (item.file !== "manifest.json" && !dnrRuleSet.has(item.file)) {
        item.context = primaryContextByPath.get(item.file) ?? item.context;
      }
      combinedFindings.push(item);
    }
  }

  const { flows, flowChains, omittedWildcardFlows } = linkCrossContextFlowsWithStats(endpoints);
  const findings = sortAndIdFindings(combinedFindings);
  const manifestEntrypoints = computeManifestEntrypointsStatus(
    cache.metadata?.manifestEntrypoints,
    cache.filesByPath
  );

  const allDeclaredPerms = [
    ...(cache.metadata?.permissions ?? []),
    ...(cache.metadata?.optionalPermissions ?? []),
  ];
  const permissionUsage = computePermissionUsageCounts(
    allDeclaredPerms,
    files,
    cache.metadata?.dnrSummary ?? null
  );

  if (cache.metadata) {
    cache.metadata = {
      ...cache.metadata,
      manifestEntrypoints,
      permissionUsage,
    };
  }

  const stats = computeStatsFromFiles(
    files,
    cssUrls,
    cache.metadata?.dnrSummary ?? null,
    cache.durationMs,
    omittedWildcardFlows
  );

  return {
    updatedContextsByPath,
    endpoints,
    flows,
    flowChains,
    findings,
    urls,
    cssUrls,
    manifestEntrypoints,
    permissionUsage,
    stats,
  };
}