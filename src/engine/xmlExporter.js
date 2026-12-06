import { zipSync, strToU8 } from "fflate";

const CONTEXT_PRIORITY = {
  SW: 0,
  CS_ISOLATED: 1,
  CS_MAIN: 2,
  UI: 3,
  OFFSCREEN: 4,
  SANDBOX: 5,
  WAR: 6,
  UNKNOWN: 7,
};

const MIN_CHUNK_TOKENS = 10000;
const CHARS_PER_TOKEN = 4;

/**
 * Allowlist-only media Base64 data-URI matcher (>= 200 base64 chars).
 * SECURITY GUARD: Explicitly matches ONLY image, font, audio, and video MIME types.
 * Never matches data:text/javascript, data:application/javascript, data:text/html,
 * data:application/octet-stream, or data:application/wasm.
 */
const MEDIA_BASE64_DATA_URI_RE =
  /data:((?:image|font|audio|video)\/[a-z0-9.+-]+|application\/(?:font-[a-z0-9.+-]+|x-font-[a-z0-9.+-]+|vnd\.ms-fontobject))(?:;[a-z0-9.+-]+=[^;,\s"'`)]+)*;base64,([A-Za-z0-9+/=]{200,})/gi;

// Clean boundary heuristics for single-file splitting (within the last 15% of a chunk budget)
const BOUNDARY_BEFORE_RE =
  /^\s*(?:(?:export\s+(?:default\s+)?)?(?:async\s+)?function\b|(?:export\s+(?:default\s+)?)?class\b|export\s+(?:const|let|var)\b|module\.exports\b|\/\/|\/\*)/;
const BOUNDARY_AFTER_RE = /^\s*(?:$|\}[;,]?\s*$)/;

export const GEMINI_PROMPT_PRESETS = {
  none: {
    id: "none",
    label: "Raw XML Only",
    shortLabel: "None",
    description: "Export pure structured XML without prepended review instructions.",
    instruction: "",
  },
  mv3_policy: {
    id: "mv3_policy",
    label: "MV3 Policy & CWS Compliance",
    shortLabel: "MV3 Policy",
    description:
      "Audit for Remotely Hosted Code, obfuscation, DNR abuse, permission justification, and single-purpose compliance.",
    instruction: [
      "You are auditing a Chrome extension package for Chrome Web Store security and Manifest V3 policy compliance.",
      "Review the metadata, manifest audit, cross-context flows, static findings, binary inventory, and line-numbered source files below.",
      "Provide a structured findings report citing exact `file:line` references covering:",
      "1. Remotely Hosted Code (RHC) & dynamic execution risks (`eval`, `new Function`, remote script injection, `importScripts`, sandbox abuse).",
      "2. Heavy obfuscation, hidden logic, or Trojan vendor/locale files invoking privileged extension APIs.",
      "3. Over-privileged permissions, broad host permissions, `chrome_settings_overrides`, or `declarativeNetRequest` header stripping / traffic hijacking.",
      "4. Single-purpose policy alignment and undisclosed data collection or external transmission.",
      "5. Final verdict (APPROVE / NEEDS_REVIEW / REJECT) with concrete remediation notes.",
    ].join("\n"),
  },
  malware_exfil: {
    id: "malware_exfil",
    label: "Exfiltration & Malware Hunt",
    shortLabel: "Malware Hunt",
    description:
      "Trace cross-context data theft chains, cookie/token/clipboard harvesting, C2 endpoints, and Trojan vendor code.",
    instruction: [
      "You are performing a deep security & malware hunt on a Chrome extension package.",
      "Trace every cross-context data flow (`MAIN` -> `CS_ISOLATED` -> `SW` -> network) and verify all flagged sinks, findings, DNR rules, and external URLs.",
      "Report with exact `file:line` evidence:",
      "1. Credential, cookie, session token, form input, browsing history, or clipboard harvesting paths.",
      "2. Untrusted message bridges (missing `event.origin` / `sender.id` checks, dynamic `chrome[ns][fn]` proxies, covert `chrome.storage` relays).",
      "3. Suspicious external domains, WebSocket C2 channels, uninstall URLs, or stealthy exfiltration payloads.",
      "4. Trojanized vendor/locale scripts or WebAssembly loaders hiding sensitive capabilities.",
      "5. Severity-ranked threat summary distinguishing confirmed malicious behavior from benign false positives.",
    ].join("\n"),
  },
  permission_review: {
    id: "permission_review",
    label: "Permission & Host Justification",
    shortLabel: "Permissions",
    description:
      "Map every declared permission, host pattern, and DNR ruleset to actual code usage and flag unused or overly broad grants.",
    instruction: [
      "You are conducting a least-privilege permission and host-access audit on a Chrome extension.",
      "Cross-reference `manifest.json` (`permissions`, `optional_permissions`, `host_permissions`, `optional_host_permissions`, `externally_connectable`, `web_accessible_resources`, and DNR rulesets) against the included source code.",
      "Produce a mapping table with exact `file:line` citations showing:",
      "1. Each declared permission/host pattern -> concrete API call sites that require it (or mark UNUSED).",
      "2. Any broad host patterns (`<all_urls>`, `*://*/*`) that could be narrowed to specific domains or `activeTab`.",
      "3. Any sensitive API combinations (e.g., `cookies` + broad hosts, `scripting` + `MAIN` world, DNR `modifyHeaders`).",
      "4. Concrete recommendations to minimize the extension's permission footprint.",
    ].join("\n"),
  },
};

export const GEMINI_PROMPT_PRESET_LIST = Object.values(GEMINI_PROMPT_PRESETS);

function escapeXml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function wrapCdata(content) {
  const safeContent = String(content ?? "").replace(/\]\]>/g, "]]]]><![CDATA[>");
  return `<![CDATA[\n${safeContent}\n]]>`;
}

/**
 * Strips large (>= 200 base64 chars) media-only data URIs (image, font, audio, video)
 * to save LLM tokens while strictly preserving executable/binary smuggling MIME types.
 * Never alters line counts so 1:1 canonical line numbers stay exact.
 */
export function stripMediaBase64(text) {
  if (!text || typeof text !== "string" || !text.includes("base64,")) {
    return { text: String(text ?? ""), strippedCount: 0, savedChars: 0 };
  }

  let strippedCount = 0;
  let savedChars = 0;

  MEDIA_BASE64_DATA_URI_RE.lastIndex = 0;
  const cleaned = text.replace(MEDIA_BASE64_DATA_URI_RE, (fullMatch, mimeType, b64Payload) => {
    strippedCount += 1;
    const approxKb = Math.max(1, Math.round((b64Payload.length * 0.75) / 1024));
    const replacement = `[DATA_URI_STRIPPED:${String(mimeType).toLowerCase()},${approxKb}KB]`;
    savedChars += Math.max(0, fullMatch.length - replacement.length);
    return replacement;
  });

  return { text: cleaned, strippedCount, savedChars };
}

/**
 * Rough token estimate (~4 characters per token) for LLM context budgeting.
 */
export function estimateTokens(text) {
  if (!text) return 0;
  return Math.ceil(String(text).length / CHARS_PER_TOKEN);
}

/**
 * Fast O(N) token estimate for currently checked text files plus XML preamble overhead.
 * Intentionally avoids running regex/XML serialization during checkbox clicks.
 */
export function estimateSelectedTokens(report, selectedPaths) {
  if (!report || !Array.isArray(report.files)) {
    return { selectedCount: 0, totalChars: 0, approxTokens: 0 };
  }

  const pathSet = selectedPaths instanceof Set ? selectedPaths : new Set(selectedPaths ?? []);
  let selectedCount = 0;
  let totalChars = 0;

  for (const file of report.files) {
    if (file.isBinary || !pathSet.has(file.path)) continue;
    selectedCount += 1;
    const len = (file.content ?? "").length;
    // Account for line-number prefixes (~6% overhead) and XML tags
    totalChars += Math.round(len * 1.06) + 140;
  }

  const headerOverheadChars =
    1400 +
    (report.files?.length ?? 0) * 95 +
    (report.flows?.length ?? 0) * 280 +
    (report.findings?.length ?? 0) * 200;

  const grandTotalChars = selectedCount > 0 ? totalChars + headerOverheadChars : 0;

  return {
    selectedCount,
    totalChars: grandTotalChars,
    approxTokens: Math.ceil(grandTotalChars / CHARS_PER_TOKEN),
  };
}

function getBestContextRank(contexts) {
  let best = CONTEXT_PRIORITY.UNKNOWN;
  for (const ctx of contexts ?? []) {
    const rank = CONTEXT_PRIORITY[ctx] ?? CONTEXT_PRIORITY.UNKNOWN;
    if (rank < best) best = rank;
  }
  return best;
}

function getAuditFilePriority(file, dnrRuleSet) {
  if (file.path === "manifest.json") return 0;
  if (dnrRuleSet.has(file.path)) return 1;
  if (file.priorityGroup === "core_scripts") return 2;
  if (file.priorityGroup === "pages_styles") return 3;
  return 4;
}

function sortSelectedFilesForAudit(files, dnrRuleSet) {
  return [...files].sort((a, b) => {
    const pDiff = getAuditFilePriority(a, dnrRuleSet) - getAuditFilePriority(b, dnrRuleSet);
    if (pDiff !== 0) return pDiff;

    if (a.priorityGroup === "core_scripts" && b.priorityGroup === "core_scripts") {
      const ctxDiff = getBestContextRank(a.contexts) - getBestContextRank(b.contexts);
      if (ctxDiff !== 0) return ctxDiff;
      const sinkDiff = (b.sinks?.length ?? 0) - (a.sinks?.length ?? 0);
      if (sinkDiff !== 0) return sinkDiff;
    }

    if (Boolean(a.hasTrojanApi) !== Boolean(b.hasTrojanApi)) {
      return a.hasTrojanApi ? -1 : 1;
    }

    return a.path.localeCompare(b.path);
  });
}

function getInventoryStatus(file, selectedSet) {
  if (file.isBinary) {
    return file.isWasm ? "[BINARY,WASM]" : "[BINARY]";
  }
  if (selectedSet.has(file.path)) {
    return "[INCLUDED]";
  }
  if (file.skippedReason === "exceeds_single_text_limit") {
    return "[SKIPPED: oversized>5MB]";
  }
  if (file.noiseReason) {
    return `[SKIPPED: ${file.noiseReason}]`;
  }
  if (file.isVendor) return "[SKIPPED: vendor]";
  if (file.isLocale) return "[SKIPPED: locale]";
  if (file.isMeta) return "[SKIPPED: meta]";
  if (file.isIgnoredByGlob) return "[SKIPPED: ignore-glob]";
  return "[SKIPPED: unchecked]";
}

function buildFileFlags(file, dnrRuleSet) {
  const flags = [];
  if (dnrRuleSet.has(file.path)) flags.push("DNR");
  if (file.isWasm) flags.push("WASM");
  if (file.hasTrojanApi) flags.push("TROJAN");
  if (file.isObfuscated || file.highEntropy) flags.push("OBF");
  if (file.forceScanned) flags.push("FORCE_SCANNED");
  return flags.join(",");
}

function buildPreambleXml(report, selectedSet, dnrRuleSet, options = {}) {
  const { maxJsUrls = 250, maxCssUrls = 150 } = options;
  const meta = report.metadata ?? {};
  const files = report.files ?? [];
  const flows = report.flows ?? [];
  const findings = report.findings ?? [];
  const urls = report.urls ?? [];
  const cssUrls = report.cssUrls ?? [];
  const binaryFiles = files.filter((f) => f.isBinary);
  const dnrSummary = meta.dnrSummary ?? null;
  const manifestEntrypoints = meta.manifestEntrypoints ?? [];

  const out = [];

  // 1. Package Metadata
  out.push(`  <package_metadata>`);
  out.push(`    <name>${escapeXml(meta.name ?? "Unknown")}</name>`);
  if (meta.rawName && meta.rawName !== meta.name) {
    out.push(`    <raw_name>${escapeXml(meta.rawName)}</raw_name>`);
  }
  out.push(`    <version>${escapeXml(meta.version ?? "0.0.0")}</version>`);
  out.push(`    <manifest_version>${escapeXml(meta.manifestVersion ?? "?")}</manifest_version>`);
  out.push(`    <archive_format>${escapeXml(meta.format ?? "UNKNOWN")}</archive_format>`);
  out.push(`    <sha256>${escapeXml(meta.sha256 ?? "")}</sha256>`);
  out.push(`    <package_bytes>${Number(meta.packageBytes) || 0}</package_bytes>`);
  if (meta.manifestParseStatus) {
    out.push(`    <manifest_parse_status>${escapeXml(meta.manifestParseStatus)}</manifest_parse_status>`);
  }
  if (meta.strippedWrapperDir) {
    out.push(`    <stripped_wrapper_dir>${escapeXml(meta.strippedWrapperDir)}</stripped_wrapper_dir>`);
  }
  out.push(`  </package_metadata>`);

  // 2. Complete File Inventory
  out.push(`  <file_inventory total="${files.length}">`);
  for (const file of files) {
    const status = getInventoryStatus(file, selectedSet);
    const flags = buildFileFlags(file, dnrRuleSet);
    const contexts = (file.contexts ?? []).join(",");
    const attrs = [
      `path="${escapeXml(file.path)}"`,
      `status="${escapeXml(status)}"`,
      `bytes="${file.bytes}"`,
      `contexts="${escapeXml(contexts)}"`,
      `parse_mode="${escapeXml(file.parseMode ?? "unknown")}"`,
      `sinks="${file.sinks?.length ?? 0}"`,
    ];
    if (flags) attrs.push(`flags="${escapeXml(flags)}"`);
    out.push(`    <entry ${attrs.join(" ")} />`);
  }
  out.push(`  </file_inventory>`);

  // 3. Manifest & DNR Audit
  out.push(`  <manifest_audit>`);
  out.push(`    <permissions>${escapeXml(JSON.stringify(meta.permissions ?? []))}</permissions>`);
  if ((meta.optionalPermissions?.length ?? 0) > 0) {
    out.push(
      `    <optional_permissions>${escapeXml(JSON.stringify(meta.optionalPermissions))}</optional_permissions>`
    );
  }
  out.push(`    <host_permissions>${escapeXml(JSON.stringify(meta.hostPermissions ?? []))}</host_permissions>`);
  if ((meta.optionalHostPermissions?.length ?? 0) > 0) {
    out.push(
      `    <optional_host_permissions>${escapeXml(JSON.stringify(meta.optionalHostPermissions))}</optional_host_permissions>`
    );
  }
  if (meta.externallyConnectable) {
    out.push(
      `    <externally_connectable>${escapeXml(JSON.stringify(meta.externallyConnectable))}</externally_connectable>`
    );
  }
  if (meta.chromeSettingsOverrides) {
    out.push(
      `    <chrome_settings_overrides>${escapeXml(JSON.stringify(meta.chromeSettingsOverrides))}</chrome_settings_overrides>`
    );
  }
  if (manifestEntrypoints.length > 0) {
    out.push(`    <entrypoints count="${manifestEntrypoints.length}">`);
    for (const ep of manifestEntrypoints) {
      out.push(
        `      <entrypoint path="${escapeXml(ep.path)}" role="${escapeXml(ep.role)}" status="${escapeXml(ep.status)}" manifest_line="${ep.manifestLine ?? 1}" />`
      );
    }
    out.push(`    </entrypoints>`);
  }
  if (dnrSummary && dnrSummary.totalRulesets > 0) {
    out.push(
      `    <dnr_summary rulesets="${dnrSummary.totalRulesets}" total_rules="${dnrSummary.totalRules}" security_header_strips="${dnrSummary.securityHeaderStrips}" auth_header_tampers="${dnrSummary.authHeaderTampers}" redirects="${dnrSummary.redirects}" broad_rules="${dnrSummary.broadRules}" regex_rules="${dnrSummary.regexRules}">`
    );
    for (const rs of dnrSummary.rulesets ?? []) {
      out.push(
        `      <ruleset path="${escapeXml(rs.path)}" status="${escapeXml(rs.status)}" rules="${rs.ruleCount}" flagged="${rs.flaggedCount}" actions="${escapeXml(JSON.stringify(rs.actionCounts ?? {}))}" />`
      );
    }
    out.push(`    </dnr_summary>`);
  }
  out.push(`  </manifest_audit>`);

  // 4. Cross-Context Flows
  out.push(`  <cross_context_flows count="${flows.length}">`);
  for (const f of flows) {
    out.push(
      `    <flow id="${escapeXml(f.id)}" risk="${escapeXml(f.risk)}" channel="${escapeXml(f.channel)}" key="${escapeXml(f.key)}" reason="${escapeXml(f.reason)}">`
    );
    out.push(
      `      <sender file="${escapeXml(f.sender.file)}" context="${escapeXml(f.sender.context)}" line="${f.sender.line}" api="${escapeXml(f.sender.api)}" />`
    );
    out.push(
      `      <receiver file="${escapeXml(f.receiver.file)}" context="${escapeXml(f.receiver.context)}" line="${f.receiver.line}" api="${escapeXml(f.receiver.api)}" nearby_sinks="${escapeXml((f.receiver.nearbySinks ?? []).join(","))}" />`
    );
    out.push(`    </flow>`);
  }
  out.push(`  </cross_context_flows>`);

  // 5. Security Findings
  out.push(`  <security_findings count="${findings.length}">`);
  for (const item of findings) {
    out.push(
      `    <finding id="${escapeXml(item.id)}" severity="${escapeXml(item.severity)}" rule="${escapeXml(item.ruleId)}" file="${escapeXml(item.file)}" line="${item.line}" context="${escapeXml(item.context)}">${escapeXml(item.message)}</finding>`
    );
  }
  out.push(`  </security_findings>`);

  // 6. Binary & WASM Assets
  out.push(`  <binary_assets count="${binaryFiles.length}">`);
  for (const b of binaryFiles) {
    out.push(
      `    <asset path="${escapeXml(b.path)}" wasm="${b.isWasm ? "true" : "false"}" bytes="${b.bytes}" magic_hex="${escapeXml(b.magicHex)}" />`
    );
  }
  out.push(`  </binary_assets>`);

  // 7. Extracted URLs (JS + CSS-sourced)
  const cappedJsUrls = urls.slice(0, maxJsUrls);
  const cappedCssUrls = cssUrls.slice(0, maxCssUrls);
  out.push(
    `  <extracted_urls count="${urls.length}" included="${cappedJsUrls.length}" css_count="${cssUrls.length}" css_included="${cappedCssUrls.length}">`
  );
  for (const u of cappedJsUrls) {
    out.push(
      `    <url source="code" file="${escapeXml(u.file)}" line="${u.line}" context="${escapeXml(u.context)}">${escapeXml(u.url)}</url>`
    );
  }
  for (const u of cappedCssUrls) {
    out.push(
      `    <url source="css" file="${escapeXml(u.file)}" line="${u.line}" context="${escapeXml(u.context)}">${escapeXml(u.url)}</url>`
    );
  }
  out.push(`  </extracted_urls>`);

  return out.join("\n");
}

function buildFileOpenTag(file, meta) {
  const attrs = [
    `path="${escapeXml(file.path)}"`,
    `contexts="${escapeXml((file.contexts ?? []).join(","))}"`,
    `view="${meta.viewMode}"`,
    `parse_mode="${escapeXml(file.parseMode ?? "unknown")}"`,
    `sinks="${file.sinks?.length ?? 0}"`,
    `bytes="${file.bytes}"`,
    `lines="${meta.startLine}-${meta.endLine}"`,
  ];
  if (meta.totalChunks > 1) {
    attrs.push(`chunk="${meta.chunkIndex}/${meta.totalChunks}"`);
  }
  return `    <file ${attrs.join(" ")}>`;
}

function formatNumberedLines(rawText) {
  if (!rawText || rawText.length === 0) {
    return [];
  }
  const lines = rawText.split("\n");
  const numbered = new Array(lines.length);
  for (let i = 0; i < lines.length; i++) {
    numbered[i] = {
      lineNum: i + 1,
      rawLine: lines[i],
      text: `${i + 1}: ${lines[i]}`,
    };
  }
  return numbered;
}

/**
 * Slices a single file's numbered lines into budget-bounded segments.
 * Prefers function/class/export/comment/blank/closing-brace boundaries within the last 15%
 * of each budget, and safely sub-slices ultra-long single minified lines.
 */
function splitFileIntoSegments(numberedLines, firstChunkBudget, fullChunkBudget) {
  if (numberedLines.length === 0) {
    return [{ startLine: 0, endLine: 0, body: "" }];
  }

  const segments = [];
  let idx = 0;
  let currentBudget = Math.max(4000, firstChunkBudget);
  const regularBudget = Math.max(4000, fullChunkBudget);

  while (idx < numberedLines.length) {
    const firstLine = numberedLines[idx];

    // Guard: handle an ultra-long single line (e.g. raw minified blob) that alone exceeds budget
    if (firstLine.text.length > currentBudget) {
      const sliceLimit = Math.max(2000, currentBudget - 120);
      const rawLine = firstLine.rawLine;
      const totalSlices = Math.ceil(rawLine.length / sliceLimit);

      for (let s = 0; s < totalSlices; s++) {
        const chunkText = rawLine.slice(s * sliceLimit, (s + 1) * sliceLimit);
        segments.push({
          startLine: firstLine.lineNum,
          endLine: firstLine.lineNum,
          body: `${firstLine.lineNum} [slice ${s + 1}/${totalSlices}]: ${chunkText}`,
        });
      }

      idx += 1;
      currentBudget = regularBudget;
      continue;
    }

    const startIdx = idx;
    const minBoundaryChars = Math.floor(currentBudget * 0.85);
    let accChars = 0;
    let endIdx = startIdx;
    let bestBoundaryEndIdx = -1;

    while (endIdx < numberedLines.length) {
      const item = numberedLines[endIdx];
      const nextLen = item.text.length + 1;

      if (endIdx > startIdx && accChars + nextLen > currentBudget) {
        break;
      }

      // Check clean boundary BEFORE starting a new declaration/comment when >= 85% full
      if (
        endIdx > startIdx &&
        accChars >= minBoundaryChars &&
        BOUNDARY_BEFORE_RE.test(item.rawLine)
      ) {
        bestBoundaryEndIdx = endIdx - 1;
      }

      accChars += nextLen;

      // Check clean boundary AFTER a blank or closing-brace line when >= 85% full
      if (accChars >= minBoundaryChars && BOUNDARY_AFTER_RE.test(item.rawLine)) {
        bestBoundaryEndIdx = endIdx;
      }

      endIdx += 1;
    }

    const reachedEof = endIdx >= numberedLines.length;
    const finalEndIdx =
      !reachedEof && bestBoundaryEndIdx >= startIdx ? bestBoundaryEndIdx : endIdx - 1;

    const sliceParts = [];
    for (let k = startIdx; k <= finalEndIdx; k++) {
      sliceParts.push(numberedLines[k].text);
    }

    segments.push({
      startLine: numberedLines[startIdx].lineNum,
      endLine: numberedLines[finalEndIdx].lineNum,
      body: sliceParts.join("\n"),
    });

    idx = finalEndIdx + 1;
    currentBudget = regularBudget;
  }

  return segments;
}

function buildBaseFileName(report) {
  const meta = report?.metadata ?? {};
  const safeName =
    String(meta.name ?? "extension")
      .replace(/[^A-Za-z0-9_-]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 48) || "extension";
  const safeVersion = String(meta.version ?? "0.0.0").replace(/[^A-Za-z0-9._-]+/g, "_");
  return `${safeName}_v${safeVersion}_gemini_bundle`;
}

function buildPartHeaderText(presetId, partIndex, totalParts) {
  const preset = GEMINI_PROMPT_PRESETS[presetId] ?? GEMINI_PROMPT_PRESETS.none;
  const blocks = [];

  if (partIndex === 1) {
    if (preset.instruction) {
      blocks.push(preset.instruction);
    }
    if (totalParts > 1) {
      blocks.push(
        `[MULTI-PART BUNDLE: Part 1 of ${totalParts}] This extension audit bundle has been split into ${totalParts} parts to stay within optimal context limits. Acknowledge receipt of Parts 1 through ${totalParts - 1} briefly, and wait until Part ${totalParts} of ${totalParts} is provided before delivering your full final security verdict.`
      );
    }
  } else if (totalParts > 1) {
    blocks.push(
      partIndex < totalParts
        ? `[MULTI-PART BUNDLE: Part ${partIndex} of ${totalParts}] Continuation of the Chrome extension audit bundle. Acknowledge briefly and wait for Part ${totalParts} of ${totalParts} before delivering the final verdict.`
        : `[MULTI-PART BUNDLE: Part ${partIndex} of ${totalParts} — FINAL PART] All parts have now been provided. Deliver your complete security & policy analysis across the full bundle.`
    );
  }

  return blocks.length > 0 ? `${blocks.join("\n\n")}\n\n` : "";
}

/**
 * Priority-ordered, token-bounded, boundary-aware chunked Gemini XML exporter.
 * Options:
 * - selectedPaths: Set<string> | string[] | null (null = all non-binary files)
 * - maxTokensPerChunk: number (default 120000; 0 = single combined file)
 * - stripMediaB64: boolean (default true — media MIME allowlist only)
 * - useCanonicalContent: boolean (default true — uses formatted/deobfuscated canonical lines)
 * - promptPreset: "none" | "mv3_policy" | "malware_exfil" | "permission_review"
 */
export function exportChunkedGeminiXml(report, options = {}) {
  const {
    selectedPaths = null,
    maxTokensPerChunk = 120000,
    stripMediaB64 = true,
    useCanonicalContent = true,
    promptPreset = "none",
  } = options;

  const allFiles = report?.files ?? [];
  const dnrRuleSet = new Set(report?.metadata?.dnrRulePaths ?? []);

  const selectedSet =
    selectedPaths === null
      ? new Set(allFiles.filter((f) => !f.isBinary).map((f) => f.path))
      : selectedPaths instanceof Set
        ? selectedPaths
        : new Set(selectedPaths);

  const selectedTextFiles = sortSelectedFilesForAudit(
    allFiles.filter((f) => !f.isBinary && selectedSet.has(f.path)),
    dnrRuleSet
  );

  const singleFileMode = !Number.isFinite(Number(maxTokensPerChunk)) || Number(maxTokensPerChunk) <= 0;
  const effectiveMaxTokens = singleFileMode
    ? Infinity
    : Math.max(MIN_CHUNK_TOKENS, Math.trunc(Number(maxTokensPerChunk)));
  const maxChunkChars = singleFileMode ? Infinity : effectiveMaxTokens * CHARS_PER_TOKEN;

  const preset = GEMINI_PROMPT_PRESETS[promptPreset] ?? GEMINI_PROMPT_PRESETS.none;
  const part1PromptReserve = (preset.instruction ? preset.instruction.length : 0) + 480;
  const xmlEnvelopeReserve = 420;
  const fileTagReserve = 280;

  const preambleXml = buildPreambleXml(report, selectedSet, dnrRuleSet);
  let strippedB64Count = 0;

  // Draft chunks: each chunk holds `{ hasPreamble, fileBlocks: string[], filePaths: Set<string>, usedChars: number }`
  const draftChunks = [
    {
      hasPreamble: true,
      fileBlocks: [],
      filePaths: new Set(),
      usedChars: part1PromptReserve + xmlEnvelopeReserve + preambleXml.length,
    },
  ];

  const pushFreshChunk = () => {
    const fresh = {
      hasPreamble: false,
      fileBlocks: [],
      filePaths: new Set(),
      usedChars: xmlEnvelopeReserve + 260,
    };
    draftChunks.push(fresh);
    return fresh;
  };

  const fullFileBodyBudget = singleFileMode
    ? Infinity
    : Math.max(4000, maxChunkChars - xmlEnvelopeReserve - 260 - fileTagReserve);

  for (const file of selectedTextFiles) {
    const rawText = useCanonicalContent
      ? file.content ?? ""
      : file.rawContent !== null && file.rawContent !== undefined
        ? file.rawContent
        : file.content ?? "";

    const viewMode =
      useCanonicalContent && file.normalizationMode && file.normalizationMode !== "none"
        ? `canonical:${file.normalizationMode}`
        : "raw";

    let processedText = rawText;
    if (stripMediaB64) {
      const stripped = stripMediaBase64(processedText);
      processedText = stripped.text;
      strippedB64Count += stripped.strippedCount;
    }

    const numberedLines = formatNumberedLines(processedText);
    const fullNumberedBody = numberedLines.map((l) => l.text).join("\n");
    const wholeFileXml = [
      buildFileOpenTag(file, {
        viewMode,
        startLine: numberedLines.length > 0 ? 1 : 0,
        endLine: numberedLines.length,
        chunkIndex: 1,
        totalChunks: 1,
      }),
      wrapCdata(fullNumberedBody),
      `    </file>`,
    ].join("\n");

    let currentChunk = draftChunks[draftChunks.length - 1];

    // Case A: Single-file mode OR entire file fits cleanly in the current chunk
    if (singleFileMode || currentChunk.usedChars + wholeFileXml.length + 2 <= maxChunkChars) {
      currentChunk.fileBlocks.push(wholeFileXml);
      currentChunk.filePaths.add(file.path);
      currentChunk.usedChars += wholeFileXml.length + 2;
      continue;
    }

    // Case B: Entire file fits cleanly in a fresh chunk -> flush current chunk instead of splitting
    if (wholeFileXml.length <= fullFileBodyBudget + fileTagReserve) {
      currentChunk = pushFreshChunk();
      currentChunk.fileBlocks.push(wholeFileXml);
      currentChunk.filePaths.add(file.path);
      currentChunk.usedChars += wholeFileXml.length + 2;
      continue;
    }

    // Case C: Single file exceeds a full chunk budget -> split across clean line boundaries
    const remainingInCurrent = maxChunkChars - currentChunk.usedChars - fileTagReserve;
    const minUsefulRemainder = Math.max(8000, Math.floor(maxChunkChars * 0.25));

    let firstSegmentBudget;
    if (remainingInCurrent >= minUsefulRemainder) {
      firstSegmentBudget = remainingInCurrent;
    } else {
      currentChunk = pushFreshChunk();
      firstSegmentBudget = fullFileBodyBudget;
    }

    const segments = splitFileIntoSegments(
      numberedLines,
      firstSegmentBudget,
      fullFileBodyBudget
    );

    for (let s = 0; s < segments.length; s++) {
      const seg = segments[s];
      const segXml = [
        buildFileOpenTag(file, {
          viewMode,
          startLine: seg.startLine,
          endLine: seg.endLine,
          chunkIndex: s + 1,
          totalChunks: segments.length,
        }),
        wrapCdata(seg.body),
        `    </file>`,
      ].join("\n");

      if (s > 0) {
        currentChunk = pushFreshChunk();
      } else if (
        currentChunk.fileBlocks.length > 0 &&
        currentChunk.usedChars + segXml.length + 2 > maxChunkChars
      ) {
        currentChunk = pushFreshChunk();
      }

      currentChunk.fileBlocks.push(segXml);
      currentChunk.filePaths.add(file.path);
      currentChunk.usedChars += segXml.length + 2;
    }
  }

  const totalParts = draftChunks.length;
  const baseFileName = buildBaseFileName(report);
  const schemaVersion = escapeXml(report?.schemaVersion ?? "0.2.0");
  const padWidth = Math.max(2, String(totalParts).length);

  const parts = [];
  let totalChars = 0;

  for (let i = 0; i < totalParts; i++) {
    const draft = draftChunks[i];
    const partIndex = i + 1;
    const headerText = buildPartHeaderText(promptPreset, partIndex, totalParts);

    const xmlLines = [];
    xmlLines.push(`<crx_security_bundle schema="${schemaVersion}">`);
    if (totalParts > 1) {
      xmlLines.push(`  <chunk index="${partIndex}" total="${totalParts}" />`);
    }
    if (draft.hasPreamble) {
      xmlLines.push(preambleXml);
    }
    if (draft.fileBlocks.length > 0) {
      xmlLines.push(`  <files count="${draft.fileBlocks.length}">`);
      xmlLines.push(draft.fileBlocks.join("\n"));
      xmlLines.push(`  </files>`);
    } else {
      xmlLines.push(`  <files count="0" />`);
    }
    xmlLines.push(`</crx_security_bundle>`);

    const content = `${headerText}${xmlLines.join("\n")}\n`;
    const chars = content.length;
    totalChars += chars;

    const partFileName =
      totalParts === 1
        ? `${baseFileName}.txt`
        : `${baseFileName}_part${String(partIndex).padStart(padWidth, "0")}_of_${String(totalParts).padStart(padWidth, "0")}.txt`;

    parts.push({
      index: partIndex,
      total: totalParts,
      fileName: partFileName,
      content,
      chars,
      approxTokens: estimateTokens(content),
      filePaths: [...draft.filePaths],
    });
  }

  return {
    parts,
    totalChars,
    totalApproxTokens: Math.ceil(totalChars / CHARS_PER_TOKEN),
    strippedB64Count,
    baseFileName,
  };
}

/**
 * Backwards-compatible single-string Gemini XML exporter.
 */
export function exportGeminiXml(report, options = {}) {
  const bundle = exportChunkedGeminiXml(report, {
    selectedPaths: options.selectedPaths ?? null,
    maxTokensPerChunk: 0,
    stripMediaB64: options.stripMediaB64 ?? false,
    useCanonicalContent: options.useCanonicalContent ?? true,
    promptPreset: options.promptPreset ?? "none",
  });
  return bundle.parts[0]?.content ?? "";
}

/**
 * Packages all exported bundle parts into a single compressed ZIP Uint8Array using fflate.
 * Uses compression level 1 for fast Chromebook bundling (~15 ms) without blocking the UI.
 */
export function buildExportZipBytes(parts) {
  if (!Array.isArray(parts) || parts.length === 0) {
    throw new Error("No export parts available to package into a ZIP archive.");
  }

  const zipInput = {};
  const seenNames = new Set();

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    let name = String(part.fileName || `bundle_part_${i + 1}.txt`);
    if (seenNames.has(name)) {
      name = `part_${i + 1}_${name}`;
    }
    seenNames.add(name);
    zipInput[name] = strToU8(String(part.content ?? ""));
  }

  return zipSync(zipInput, { level: 1 });
}