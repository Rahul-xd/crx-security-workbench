import { stripBom } from "./crxUnpacker.js";
import { isVendorDirPath, isMetaPath } from "./vendorAndEntropy.js";

const BROAD_HOST_PATTERNS = new Set([
  "<all_urls>",
  "*://*/*",
  "http://*/*",
  "https://*/*",
]);

const SENSITIVE_PERMISSIONS = new Set([
  "cookies",
  "scripting",
  "declarativeNetRequest",
  "declarativeNetRequestWithHostAccess",
  "webRequest",
  "webRequestBlocking",
  "tabs",
  "history",
  "downloads",
  "clipboardRead",
  "nativeMessaging",
]);

const CONTEXT_PRECEDENCE = {
  SW: 0,
  OFFSCREEN: 1,
  UI: 2,
  CS_ISOLATED: 3,
  CS_MAIN: 4,
  SANDBOX: 5,
  WAR: 6,
  UNKNOWN: 7,
};

const SCRIPT_SRC_RE = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
const JS_EXT_RE = /\.(js|mjs|cjs)$/i;
const THIN_LOADER_MAX_BYTES = 2048;
const THIN_LOADER_MAX_LINES_BYTE_GUARD = 16384;
const THIN_LOADER_MAX_NON_EMPTY_LINES = 20;
const THIN_LOADER_MAX_SINGLE_LINE_CHARS = 1000;
const MAX_LOADER_PROPAGATION_DEPTH = 2;
const LOADER_SEED_CONTEXTS = new Set(["SW", "CS_ISOLATED", "CS_MAIN"]);

// MV3 declarativeNetRequest static ruleset audit lists
const CRITICAL_SECURITY_HEADERS = new Set([
  "content-security-policy",
  "x-frame-options",
  "strict-transport-security",
]);

const HIGH_SECURITY_HEADERS = new Set([
  "content-security-policy-report-only",
  "x-content-type-options",
  "x-xss-protection",
  "permissions-policy",
  "cross-origin-opener-policy",
  "cross-origin-embedder-policy",
  "cross-origin-resource-policy",
]);

const AUTH_SENSITIVE_HEADERS = new Set([
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "origin",
  "referer",
]);

const MAX_DNR_FINDINGS_PER_RULE_CATEGORY = 15;
const MAX_DNR_AUTO_FORMAT_BYTES = 512 * 1024;
const MAX_DNR_AUTO_FORMAT_RULES = 2000;

/**
 * Sorts an iterable of execution contexts by strict privilege precedence:
 * SW > OFFSCREEN > UI > CS_ISOLATED > CS_MAIN > SANDBOX > WAR > UNKNOWN.
 */
export function sortContextsByPrecedence(contexts) {
  const unique = [];
  const seen = new Set();

  for (const ctx of contexts ?? []) {
    if (typeof ctx !== "string" || !ctx || seen.has(ctx)) continue;
    seen.add(ctx);
    unique.push(ctx);
  }

  const filtered =
    unique.length > 1 ? unique.filter((c) => c !== "UNKNOWN") : unique;

  if (filtered.length === 0) return ["UNKNOWN"];

  filtered.sort((a, b) => {
    const rankA = CONTEXT_PRECEDENCE[a] ?? CONTEXT_PRECEDENCE.UNKNOWN;
    const rankB = CONTEXT_PRECEDENCE[b] ?? CONTEXT_PRECEDENCE.UNKNOWN;
    if (rankA !== rankB) return rankA - rankB;
    return a.localeCompare(b);
  });

  return filtered;
}

export function normalizePath(rawPath) {
  if (!rawPath || typeof rawPath !== "string") return "";
  return rawPath
    .replace(/\\/g, "/")
    .replace(/^\.?\//, "")
    .split("?")[0]
    .split("#")[0];
}

export function resolveRelativePath(baseHtmlPath, refPath) {
  if (!refPath || typeof refPath !== "string") return "";
  if (/^(https?:|chrome-extension:|moz-extension:|data:|blob:)/i.test(refPath)) {
    return "";
  }
  if (refPath.startsWith("/")) {
    return normalizePath(refPath.slice(1));
  }

  const baseParts = normalizePath(baseHtmlPath).split("/").slice(0, -1);
  const refParts = refPath.split("?")[0].split("#")[0].split("/");

  for (const part of refParts) {
    if (!part || part === ".") continue;
    if (part === "..") {
      baseParts.pop();
    } else {
      baseParts.push(part);
    }
  }
  return baseParts.join("/");
}

/**
 * Strips JSONC comments (// and block comments) outside string literals and removes trailing commas.
 */
function sanitizeRelaxedJson(rawText) {
  let out = "";
  let i = 0;
  const len = rawText.length;
  let inString = false;

  while (i < len) {
    const ch = rawText[i];
    const next = rawText[i + 1];

    if (inString) {
      out += ch;
      if (ch === "\\" && i + 1 < len) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      const nl = rawText.indexOf("\n", i + 2);
      if (nl === -1) break;
      out += "\n";
      i = nl + 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      const end = rawText.indexOf("*/", i + 2);
      if (end === -1) break;
      const commentBody = rawText.slice(i, end + 2);
      const newlineCount = (commentBody.match(/\n/g) || []).length;
      out += "\n".repeat(newlineCount);
      i = end + 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out.replace(/,\s*([}\]])/g, "$1");
}

/**
 * Parses manifest.json with BOM, comment, and trailing-comma tolerance and pre-formats it
 * cleanly (2-space indent) so manifest findings point to exact line numbers.
 */
export function parseAndFormatManifest(rawContent) {
  const clean = stripBom(String(rawContent ?? ""));

  try {
    const parsed = JSON.parse(clean);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return {
        manifest: parsed,
        formattedContent: JSON.stringify(parsed, null, 2),
        parseStatus: "strict",
        parseError: null,
      };
    }
    return {
      manifest: {},
      formattedContent: clean,
      parseStatus: "failed",
      parseError: "manifest.json root value must be a JSON object.",
    };
  } catch (strictErr) {
    try {
      const sanitized = sanitizeRelaxedJson(clean);
      const parsed = JSON.parse(sanitized);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return {
          manifest: parsed,
          formattedContent: JSON.stringify(parsed, null, 2),
          parseStatus: "relaxed",
          parseError: strictErr instanceof Error ? strictErr.message : String(strictErr),
        };
      }
    } catch {
      // Fall through to graceful failure
    }

    return {
      manifest: {},
      formattedContent: clean,
      parseStatus: "failed",
      parseError: strictErr instanceof Error ? strictErr.message : String(strictErr),
    };
  }
}

/**
 * Finds the 1-based line number of a top-level key (or key + literal value) inside
 * pretty-printed manifest.json text.
 */
export function findManifestKeyLine(formattedManifestText, topLevelKey, valueHint = null) {
  if (!formattedManifestText || !topLevelKey) return 1;
  const lines = formattedManifestText.split("\n");
  const keyNeedle = `  "${topLevelKey}":`;
  let keyLine = -1;

  for (let i = 0; i < lines.length; i++) {
    if (lines[i].startsWith(keyNeedle)) {
      keyLine = i + 1;
      break;
    }
  }

  if (keyLine === -1) return 1;
  if (!valueHint) return keyLine;

  const valueNeedle = `"${valueHint}"`;
  for (let i = keyLine - 1; i < lines.length; i++) {
    if (i > keyLine - 1 && /^  "[^"]+":/.test(lines[i])) break;
    if (lines[i].includes(valueNeedle)) {
      return i + 1;
    }
  }

  return keyLine;
}

function parseAndFormatDnrJson(rawContent) {
  const clean = stripBom(String(rawContent ?? ""));

  try {
    const parsed = JSON.parse(clean);
    if (Array.isArray(parsed)) {
      const shouldPretty =
        clean.length <= MAX_DNR_AUTO_FORMAT_BYTES &&
        parsed.length <= MAX_DNR_AUTO_FORMAT_RULES;
      return {
        rules: parsed,
        formattedContent: shouldPretty ? JSON.stringify(parsed, null, 2) : null,
        parseStatus: "strict",
        parseError: null,
      };
    }
    return {
      rules: null,
      formattedContent: clean,
      parseStatus: "failed",
      parseError: "DNR ruleset root value must be a JSON array of rule objects.",
    };
  } catch (strictErr) {
    try {
      const sanitized = sanitizeRelaxedJson(clean);
      const parsed = JSON.parse(sanitized);
      if (Array.isArray(parsed)) {
        const shouldPretty =
          clean.length <= MAX_DNR_AUTO_FORMAT_BYTES &&
          parsed.length <= MAX_DNR_AUTO_FORMAT_RULES;
        return {
          rules: parsed,
          formattedContent: shouldPretty ? JSON.stringify(parsed, null, 2) : null,
          parseStatus: "relaxed",
          parseError: strictErr instanceof Error ? strictErr.message : String(strictErr),
        };
      }
    } catch {
      // Fall through to graceful failure
    }

    return {
      rules: null,
      formattedContent: clean,
      parseStatus: "failed",
      parseError: strictErr instanceof Error ? strictErr.message : String(strictErr),
    };
  }
}

/**
 * Maps each top-level rule element in a 2-space pretty-printed DNR JSON array
 * to its exact 1-based [startLine, endLine] range.
 */
function indexPrettyDnrRuleRanges(lines) {
  const ranges = [];
  let currentStart = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === "  {" || line === "  {}") {
      currentStart = i + 1;
      if (line === "  {}") {
        ranges.push({ startLine: currentStart, endLine: currentStart });
        currentStart = -1;
      }
    } else if (currentStart !== -1 && (line === "  }" || line === "  },")) {
      ranges.push({ startLine: currentStart, endLine: i + 1 });
      currentStart = -1;
    }
  }

  return ranges;
}

function findLineInRuleRange(lines, range, needle) {
  if (!range) return 1;
  if (!needle) return range.startLine;

  const lowerNeedle = String(needle).toLowerCase();
  const startIdx = Math.max(0, range.startLine - 1);
  const endIdx = Math.min(lines.length - 1, range.endLine - 1);

  for (let i = startIdx; i <= endIdx; i++) {
    if (lines[i].toLowerCase().includes(lowerNeedle)) {
      return i + 1;
    }
  }
  return range.startLine;
}

function isSecurityHeader(headerLower) {
  return (
    CRITICAL_SECURITY_HEADERS.has(headerLower) ||
    HIGH_SECURITY_HEADERS.has(headerLower) ||
    headerLower.startsWith("cross-origin-")
  );
}

function isBroadDnrCondition(condition) {
  if (!condition || typeof condition !== "object") return true;

  const hasDomainScope =
    (Array.isArray(condition.requestDomains) && condition.requestDomains.length > 0) ||
    (Array.isArray(condition.initiatorDomains) && condition.initiatorDomains.length > 0) ||
    (Array.isArray(condition.domains) && condition.domains.length > 0);

  if (hasDomainScope) return false;

  const urlFilter = typeof condition.urlFilter === "string" ? condition.urlFilter.trim() : "";
  const regexFilter = typeof condition.regexFilter === "string" ? condition.regexFilter.trim() : "";

  if (!urlFilter && !regexFilter) return true;

  if (urlFilter) {
    if (
      urlFilter === "*" ||
      urlFilter === "||" ||
      urlFilter === "http" ||
      urlFilter === "https" ||
      urlFilter === "http://" ||
      urlFilter === "https://" ||
      urlFilter === "*://*/*" ||
      /^[\*|/:]+$/.test(urlFilter)
    ) {
      return true;
    }
  }

  if (regexFilter) {
    if (
      /^\^?(?:https?:\\?\/\\?\/)?\(\?:?https\?\\?\/\\?\/\)\??\.\*\$?$/i.test(regexFilter) ||
      /^\^?\.\*\$?$/.test(regexFilter) ||
      /^\^?\.\+\$?$/.test(regexFilter) ||
      /^\^?https\?:\/\/\.\*/i.test(regexFilter)
    ) {
      return true;
    }
  }

  return false;
}

function getExternalRedirectTarget(redirectObj) {
  if (!redirectObj || typeof redirectObj !== "object") return null;

  if (typeof redirectObj.url === "string" && /^https?:\/\//i.test(redirectObj.url.trim())) {
    return redirectObj.url.trim();
  }
  if (
    typeof redirectObj.regexSubstitution === "string" &&
    /^https?:\/\//i.test(redirectObj.regexSubstitution.trim())
  ) {
    return redirectObj.regexSubstitution.trim();
  }
  if (redirectObj.transform && typeof redirectObj.transform.host === "string" && redirectObj.transform.host.trim()) {
    return `host=${redirectObj.transform.host.trim()}`;
  }
  return null;
}

/**
 * Audits MV3 declarativeNetRequest static JSON rulesets declared in manifest.json.
 * Pre-formats each valid ruleset JSON in place (preserving rawContent) so findings jump
 * to exact lines inside CodeViewer.jsx.
 */
export function auditDnrRulesets(dnrRulePaths, entriesOrMap) {
  const entriesByPath =
    entriesOrMap instanceof Map
      ? entriesOrMap
      : new Map((entriesOrMap ?? []).map((e) => [e.path, e]));

  const findings = [];
  const formattedPaths = new Set();
  const rulesetSummaries = [];

  let totalRules = 0;
  let securityHeaderStrips = 0;
  let authHeaderTampers = 0;
  let redirects = 0;
  let broadRules = 0;
  let regexRules = 0;

  const uniquePaths = [...new Set((dnrRulePaths ?? []).map(normalizePath).filter(Boolean))];

  for (const rulePath of uniquePaths) {
    const entry = entriesByPath.get(rulePath);

    if (!entry) {
      rulesetSummaries.push({
        path: rulePath,
        status: "missing",
        ruleCount: 0,
        actionCounts: {},
        flaggedCount: 0,
      });
      continue;
    }

    if (entry.isBinary || entry.content === null) {
      findings.push({
        severity: "MEDIUM",
        ruleId: "DNR_BINARY_RULESET",
        file: rulePath,
        line: 1,
        context: "SW",
        message: "Declared declarativeNetRequest ruleset is binary or uninflated and could not be audited.",
      });
      rulesetSummaries.push({
        path: rulePath,
        status: "binary",
        ruleCount: 0,
        actionCounts: {},
        flaggedCount: 1,
      });
      continue;
    }

    const parsed = parseAndFormatDnrJson(entry.content);
    if (!parsed.rules) {
      findings.push({
        severity: "MEDIUM",
        ruleId: "DNR_PARSE_ERROR",
        file: rulePath,
        line: 1,
        context: "SW",
        message: `Could not parse declarativeNetRequest ruleset JSON (${parsed.parseError}).`,
      });
      rulesetSummaries.push({
        path: rulePath,
        status: "parse-error",
        ruleCount: 0,
        actionCounts: {},
        flaggedCount: 1,
      });
      continue;
    }

    let lines = [];
    let ruleRanges = [];
    if (parsed.formattedContent !== null) {
      entry.rawContent = entry.content;
      entry.content = parsed.formattedContent;
      formattedPaths.add(rulePath);
      lines = parsed.formattedContent.split("\n");
      ruleRanges = indexPrettyDnrRuleRanges(lines);
    }
    const actionCounts = {};

    let rulesetFlagged = 0;
    let secHeaderFindingsInFile = 0;
    let authHeaderFindingsInFile = 0;
    let redirectFindingsInFile = 0;
    let broadRuleFindingsInFile = 0;
    let regexCountInFile = 0;

    for (let idx = 0; idx < parsed.rules.length; idx++) {
      const rule = parsed.rules[idx];
      if (!rule || typeof rule !== "object") continue;

      totalRules += 1;
      const ruleIdLabel = rule.id !== undefined ? `#${rule.id}` : `[index ${idx}]`;
      const range = ruleRanges[idx] || { startLine: 1, endLine: 1 };
      const action = rule.action && typeof rule.action === "object" ? rule.action : {};
      const actionType = typeof action.type === "string" ? action.type : "unknown";
      const condition = rule.condition && typeof rule.condition === "object" ? rule.condition : {};

      actionCounts[actionType] = (actionCounts[actionType] || 0) + 1;

      const isBroad = isBroadDnrCondition(condition);
      const hasRegexFilter =
        typeof condition.regexFilter === "string" && condition.regexFilter.trim().length > 0;
      if (hasRegexFilter) {
        regexRules += 1;
        regexCountInFile += 1;
      }

      // 1. modifyHeaders: Security-header stripping & Auth/Cookie/Origin header tampering
      if (actionType === "modifyHeaders") {
        const headerOps = [
          ...(Array.isArray(action.responseHeaders)
            ? action.responseHeaders.map((h) => ({ ...h, direction: "response" }))
            : []),
          ...(Array.isArray(action.requestHeaders)
            ? action.requestHeaders.map((h) => ({ ...h, direction: "request" }))
            : []),
        ];

        for (const h of headerOps) {
          if (!h || typeof h.header !== "string") continue;
          const headerName = h.header.trim();
          const headerLower = headerName.toLowerCase();
          const op = typeof h.operation === "string" ? h.operation.toLowerCase() : "";

          if (isSecurityHeader(headerLower) && (op === "remove" || op === "set")) {
            securityHeaderStrips += 1;
            rulesetFlagged += 1;
            if (secHeaderFindingsInFile < MAX_DNR_FINDINGS_PER_RULE_CATEGORY) {
              secHeaderFindingsInFile += 1;
              const sev =
                CRITICAL_SECURITY_HEADERS.has(headerLower) && op === "remove"
                  ? "CRITICAL"
                  : "HIGH";
              findings.push({
                severity: sev,
                ruleId: "DNR_SECURITY_HEADER_STRIP",
                file: rulePath,
                line: findLineInRuleRange(lines, range, headerName),
                context: "SW",
                message: `DNR rule ${ruleIdLabel} ${op}s security ${h.direction} header "${headerName}"${isBroad ? " on broad URL scope" : ""}.`,
              });
            }
          } else if (
            AUTH_SENSITIVE_HEADERS.has(headerLower) &&
            (op === "set" || op === "append" || op === "remove")
          ) {
            authHeaderTampers += 1;
            rulesetFlagged += 1;
            if (authHeaderFindingsInFile < MAX_DNR_FINDINGS_PER_RULE_CATEGORY) {
              authHeaderFindingsInFile += 1;
              findings.push({
                severity: "HIGH",
                ruleId: "DNR_AUTH_HEADER_TAMPER",
                file: rulePath,
                line: findLineInRuleRange(lines, range, headerName),
                context: "SW",
                message: `DNR rule ${ruleIdLabel} ${op}s sensitive ${h.direction} header "${headerName}"${isBroad ? " on broad URL scope" : ""}.`,
              });
            }
          }
        }
      }

      // 2. redirect: Broad traffic hijacking / external redirection
      if (actionType === "redirect") {
        redirects += 1;
        const externalTarget = getExternalRedirectTarget(action.redirect);
        if (externalTarget && (isBroad || hasRegexFilter)) {
          rulesetFlagged += 1;
          broadRules += 1;
          if (redirectFindingsInFile < MAX_DNR_FINDINGS_PER_RULE_CATEGORY) {
            redirectFindingsInFile += 1;
            findings.push({
              severity: "HIGH",
              ruleId: "DNR_BROAD_REDIRECT",
              file: rulePath,
              line: findLineInRuleRange(lines, range, '"redirect"'),
              context: "SW",
              message: `DNR rule ${ruleIdLabel} redirects ${isBroad ? "broad traffic" : "regex-matched traffic"} externally (${externalTarget.slice(0, 90)}).`,
            });
          }
        } else if (isBroad) {
          broadRules += 1;
          rulesetFlagged += 1;
          if (redirectFindingsInFile < MAX_DNR_FINDINGS_PER_RULE_CATEGORY) {
            redirectFindingsInFile += 1;
            findings.push({
              severity: "MEDIUM",
              ruleId: "DNR_BROAD_REDIRECT",
              file: rulePath,
              line: findLineInRuleRange(lines, range, '"redirect"'),
              context: "SW",
              message: `DNR rule ${ruleIdLabel} applies a redirect action across a broad URL condition.`,
            });
          }
        }
      }

      // 3. Broad block / upgradeScheme or broad regexFilter rules
      if (
        (actionType === "block" || actionType === "upgradeScheme" || actionType === "allowAllRequests") &&
        isBroad
      ) {
        broadRules += 1;
        rulesetFlagged += 1;
        if (broadRuleFindingsInFile < 6) {
          broadRuleFindingsInFile += 1;
          findings.push({
            severity: "MEDIUM",
            ruleId: "DNR_BROAD_RULE",
            file: rulePath,
            line: findLineInRuleRange(lines, range, `"${actionType}"`),
            context: "SW",
            message: `DNR rule ${ruleIdLabel} applies "${actionType}" with an unscoped/broad match condition.`,
          });
        }
      }
    }

    if (regexCountInFile > 0 && broadRuleFindingsInFile === 0 && redirectFindingsInFile === 0) {
      findings.push({
        severity: "LOW",
        ruleId: "DNR_BROAD_RULE",
        file: rulePath,
        line: 1,
        context: "SW",
        message: `DNR ruleset defines ${regexCountInFile} regexFilter rule(s) out of ${parsed.rules.length} total rules.`,
      });
    }

    rulesetSummaries.push({
      path: rulePath,
      status: "parsed",
      ruleCount: parsed.rules.length,
      actionCounts,
      flaggedCount: rulesetFlagged,
    });
  }

  return {
    findings,
    formattedPaths,
    dnrSummary: {
      totalRulesets: uniquePaths.length,
      totalRules,
      securityHeaderStrips,
      authHeaderTampers,
      redirects,
      broadRules,
      regexRules,
      rulesets: rulesetSummaries,
    },
  };
}

function addContext(contextMap, rawPath, ctx) {
  const clean = normalizePath(rawPath);
  if (!clean) return;
  if (!contextMap.has(clean)) contextMap.set(clean, new Set());
  contextMap.get(clean).add(ctx);
}

function stripJsCommentsSimple(source) {
  let out = "";
  let i = 0;
  const len = source.length;
  let quote = null;

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : "";

    if (quote) {
      out += ch;
      if (ch === "\\" && i + 1 < len) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i += 1;
      continue;
    }

    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "/" && next === "/") {
      const nl = source.indexOf("\n", i + 2);
      if (nl === -1) break;
      out += "\n";
      i = nl + 1;
      continue;
    }

    if (ch === "/" && next === "*") {
      const end = source.indexOf("*/", i + 2);
      if (end === -1) break;
      out += " ";
      i = end + 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function isThinLoaderScript(entry) {
  if (!entry || entry.isBinary || typeof entry.content !== "string") return false;
  if (!JS_EXT_RE.test(entry.path)) return false;

  const byteLen = Math.max(Number(entry.bytes) || 0, entry.content.length);
  if (byteLen <= THIN_LOADER_MAX_BYTES) return true;
  if (byteLen > THIN_LOADER_MAX_LINES_BYTE_GUARD) return false;

  const lines = entry.content.split(/\r?\n/);
  let nonEmptyCount = 0;
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    if (trimmed.length > THIN_LOADER_MAX_SINGLE_LINE_CHARS) return false;
    nonEmptyCount += 1;
    if (nonEmptyCount > THIN_LOADER_MAX_NON_EMPTY_LINES) return false;
  }

  return nonEmptyCount > 0;
}

function extractThinLoaderTargets(loaderPath, rawContent, entriesByPath) {
  const cleaned = stripJsCommentsSimple(rawContent);
  const resolved = [];
  const seen = new Set();

  const recordResolved = (target) => {
    if (!target || seen.has(target) || !entriesByPath.has(target)) return;
    seen.add(target);
    resolved.push(target);
  };

  const resolveRel = (specifier) => {
    const spec = String(specifier ?? "").trim();
    if (!spec) return;
    const rel = resolveRelativePath(loaderPath, spec);
    if (rel && entriesByPath.has(rel)) {
      recordResolved(rel);
      return;
    }
    if (!spec.startsWith(".")) {
      const rootNorm = normalizePath(spec);
      if (rootNorm && entriesByPath.has(rootNorm)) {
        recordResolved(rootNorm);
      }
    }
  };

  // 1. Static side-effect ESM import: import "./assets/sw.js";
  const sideEffectImportRe = /(?:^|[;\n])\s*import\s+["']([^"']+)["']/g;
  let match;
  while ((match = sideEffectImportRe.exec(cleaned)) !== null) {
    resolveRel(match[1]);
  }

  // 2. Static binding ESM import: import x from "./assets/sw.js"; / import { a } from "./sw.js";
  const fromImportRe = /(?:^|[;\n])\s*import\s+[^;"'\n][^;]*?\bfrom\s+["']([^"']+)["']/g;
  while ((match = fromImportRe.exec(cleaned)) !== null) {
    resolveRel(match[1]);
  }

  // 3. Static dynamic import("...")
  const dynamicImportRe = /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g;
  while ((match = dynamicImportRe.exec(cleaned)) !== null) {
    resolveRel(match[1]);
  }

  // 4. Vite/CRXJS dynamic import(chrome.runtime.getURL("assets/..."))
  const runtimeGetUrlImportRe =
    /\bimport\s*\(\s*(?:(?:globalThis|self|window)\.)?(?:chrome|browser)\.runtime\.getURL\s*\(\s*["']([^"']+)["']\s*\)\s*\)/g;
  while ((match = runtimeGetUrlImportRe.exec(cleaned)) !== null) {
    recordResolved(normalizePath(match[1]));
  }

  // 5. Classic Worker importScripts("a.js", "./b.js")
  const importScriptsRe = /\bimportScripts\s*\(([^)]*)\)/g;
  const stringLitRe = /["']([^"']+)["']/g;
  while ((match = importScriptsRe.exec(cleaned)) !== null) {
    const argBlock = match[1];
    stringLitRe.lastIndex = 0;
    let argMatch;
    while ((argMatch = stringLitRe.exec(argBlock)) !== null) {
      resolveRel(argMatch[1]);
    }
  }

  return resolved;
}

/**
 * Bounded static ESM / importScripts loader propagation (max depth 2) restricted to
 * thin loader scripts (<= 2 KB or <= 20 non-empty lines) starting from SW, CS_ISOLATED,
 * and CS_MAIN entrypoints.
 */
function propagateThinLoaderContexts(contextMap, entriesByPath, manifestDeclaredPaths) {
  const queue = [];
  const visited = new Set();

  for (const [path, ctxSet] of contextMap.entries()) {
    for (const ctx of ctxSet) {
      if (!LOADER_SEED_CONTEXTS.has(ctx)) continue;
      const key = `${ctx}:${path}`;
      if (visited.has(key)) continue;
      visited.add(key);
      queue.push({ path, ctx, depth: 0 });
    }
  }

  let head = 0;
  while (head < queue.length) {
    const { path, ctx, depth } = queue[head++];
    if (depth >= MAX_LOADER_PROPAGATION_DEPTH) continue;

    const entry = entriesByPath.get(path);
    if (!isThinLoaderScript(entry)) continue;

    const targets = extractThinLoaderTargets(path, entry.content, entriesByPath);
    for (let i = 0; i < targets.length; i++) {
      const targetPath = targets[i];
      addContext(contextMap, targetPath, ctx);
      manifestDeclaredPaths.add(targetPath);

      const nextKey = `${ctx}:${targetPath}`;
      if (!visited.has(nextKey)) {
        visited.add(nextKey);
        queue.push({ path: targetPath, ctx, depth: depth + 1 });
      }
    }
  }
}

function loadLocaleMessages(manifest, entriesByPath) {
  const candidates = [];
  if (typeof manifest.default_locale === "string" && manifest.default_locale.trim()) {
    candidates.push(`_locales/${manifest.default_locale.trim()}/messages.json`);
  }
  candidates.push("_locales/en/messages.json", "_locales/en_US/messages.json");

  for (const path of entriesByPath.keys()) {
    if (/^_locales\/[^/]+\/messages\.json$/i.test(path) && !candidates.includes(path)) {
      candidates.push(path);
    }
  }

  for (const candidate of candidates) {
    let entry = entriesByPath.get(candidate);
    if (!entry) {
      const lower = candidate.toLowerCase();
      for (const [k, v] of entriesByPath.entries()) {
        if (k.toLowerCase() === lower) {
          entry = v;
          break;
        }
      }
    }

    if (!entry || entry.isBinary || !entry.content) continue;
    try {
      const parsed = JSON.parse(stripBom(entry.content));
      const lookup = new Map();
      for (const [key, val] of Object.entries(parsed)) {
        if (val && typeof val.message === "string") {
          lookup.set(key.toLowerCase(), val.message);
        }
      }
      const localeMatch = entry.path.match(/^_locales\/([^/]+)\/messages\.json$/i);
      return {
        locale: localeMatch ? localeMatch[1] : manifest.default_locale || null,
        messages: lookup,
      };
    } catch {
      // Ignore malformed locale file and try next candidate
    }
  }

  return { locale: manifest.default_locale || null, messages: new Map() };
}

export function resolveLocaleMessage(rawValue, localeMessages) {
  if (typeof rawValue !== "string") return "";
  if (!rawValue.includes("__MSG_") || !localeMessages || localeMessages.size === 0) {
    return rawValue;
  }
  return rawValue.replace(/__MSG_([A-Za-z0-9_@]+)__/g, (full, key) => {
    const resolved = localeMessages.get(key.toLowerCase());
    return resolved !== undefined ? resolved : full;
  });
}

export function propagateHtmlScriptContexts(htmlPath, htmlContent, contexts, contextMap) {
  if (!htmlContent || !contexts || contexts.size === 0) return;
  SCRIPT_SRC_RE.lastIndex = 0;
  let match;
  while ((match = SCRIPT_SRC_RE.exec(htmlContent)) !== null) {
    const target = resolveRelativePath(htmlPath, match[1]);
    if (!target) continue;
    for (const ctx of contexts) {
      addContext(contextMap, target, ctx);
    }
  }
}

function isBroadHostMatch(pattern) {
  if (typeof pattern !== "string") return false;
  return BROAD_HOST_PATTERNS.has(pattern.trim());
}

function globToRegex(pattern) {
  const escaped = normalizePath(pattern)
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

function collectCspStrings(cspField) {
  if (!cspField) return [];
  if (typeof cspField === "string") return [cspField];
  if (typeof cspField === "object") {
    return Object.values(cspField).filter((v) => typeof v === "string");
  }
  return [];
}

/**
 * Audits manifest.json, resolves __MSG_*__ names from _locales, tags all file contexts
 * with strict privilege precedence, propagates thin ESM/importScripts loaders and HTML
 * script contexts (including unreferenced extension HTML pages), tracks manifest-declared
 * entrypoints, and emits manifest findings pointing to exact formatted line numbers.
 */
export function auditManifest(manifest, rawEntries, formattedManifestText = "") {
  const contextMap = new Map();
  const findings = [];
  const entriesByPath = new Map(rawEntries.map((e) => [e.path, e]));
  const allPaths = rawEntries.map((e) => e.path);

  const declaredEntrypoints = [];
  const manifestDeclaredPaths = new Set();
  const seenEntrypointKeys = new Set();

  const registerEntrypoint = (rawPath, role, manifestKey, markAsDeclaredEntrypoint = false) => {
    const clean = normalizePath(rawPath);
    if (!clean || clean.includes("*")) return;
    if (markAsDeclaredEntrypoint) {
      manifestDeclaredPaths.add(clean);
    }
    const dedupe = `${role}:${clean}`;
    if (seenEntrypointKeys.has(dedupe)) return;
    seenEntrypointKeys.add(dedupe);
    declaredEntrypoints.push({
      path: clean,
      role,
      manifestLine: findManifestKeyLine(formattedManifestText, manifestKey, rawPath),
      exists: entriesByPath.has(clean),
      status: entriesByPath.has(clean) ? "INCLUDED" : "MISSING",
    });
  };

  const { locale, messages } = loadLocaleMessages(manifest, entriesByPath);
  const rawName = typeof manifest.name === "string" ? manifest.name : "Unknown Extension";
  const resolvedName = resolveLocaleMessage(rawName, messages);
  const rawDesc = typeof manifest.description === "string" ? manifest.description : "";
  const resolvedDescription = resolveLocaleMessage(rawDesc, messages);

  // 1. Background Service Worker (MV3) or Background Scripts / Page (MV2)
  if (manifest.background?.service_worker) {
    addContext(contextMap, manifest.background.service_worker, "SW");
    registerEntrypoint(manifest.background.service_worker, "background.service_worker", "background", true);
  }
  if (manifest.background?.page) {
    addContext(contextMap, manifest.background.page, "SW");
    registerEntrypoint(manifest.background.page, "background.page", "background", true);
  }
  for (const script of manifest.background?.scripts ?? []) {
    addContext(contextMap, script, "SW");
    registerEntrypoint(script, "background.scripts", "background", true);
  }

  // 2. Content Scripts (ISOLATED vs MAIN)
  const contentScriptMatches = new Set();
  let hasMainWorldCs = false;
  for (const cs of manifest.content_scripts ?? []) {
    const isMain = cs.world === "MAIN";
    if (isMain) hasMainWorldCs = true;
    const ctx = isMain ? "CS_MAIN" : "CS_ISOLATED";
    for (const js of cs.js ?? []) {
      addContext(contextMap, js, ctx);
      registerEntrypoint(
        js,
        isMain ? "content_scripts(MAIN)" : "content_scripts",
        "content_scripts",
        true
      );
    }
    for (const cssFile of cs.css ?? []) {
      addContext(contextMap, cssFile, ctx);
      registerEntrypoint(cssFile, "content_scripts.css", "content_scripts", false);
    }
    for (const m of cs.matches ?? []) {
      if (typeof m === "string") contentScriptMatches.add(m);
    }
  }

  // 3. UI Surfaces
  const uiRefs = [
    [manifest.action?.default_popup, "action.default_popup", "action"],
    [manifest.browser_action?.default_popup, "browser_action.default_popup", "browser_action"],
    [manifest.page_action?.default_popup, "page_action.default_popup", "page_action"],
    [manifest.options_page, "options_page", "options_page"],
    [manifest.options_ui?.page, "options_ui.page", "options_ui"],
    [manifest.side_panel?.default_path, "side_panel.default_path", "side_panel"],
    [manifest.devtools_page, "devtools_page", "devtools_page"],
    [manifest.chrome_url_overrides?.newtab, "chrome_url_overrides.newtab", "chrome_url_overrides"],
    [manifest.chrome_url_overrides?.bookmarks, "chrome_url_overrides.bookmarks", "chrome_url_overrides"],
    [manifest.chrome_url_overrides?.history, "chrome_url_overrides.history", "chrome_url_overrides"],
  ];

  for (const [page, role, key] of uiRefs) {
    if (typeof page === "string" && page.length > 0) {
      addContext(contextMap, page, "UI");
      registerEntrypoint(page, role, key, true);
    }
  }

  // 4. Sandbox Pages
  const sandboxPages = Array.isArray(manifest.sandbox?.pages) ? manifest.sandbox.pages : [];
  for (const page of sandboxPages) {
    addContext(contextMap, page, "SANDBOX");
    registerEntrypoint(page, "sandbox.pages", "sandbox", true);
  }

  // 5. Web Accessible Resources (MV3 object list or MV2 string list)
  let hasBroadWarScriptOrHtml = false;
  for (const entry of manifest.web_accessible_resources ?? []) {
    const resources =
      typeof entry === "string"
        ? [entry]
        : Array.isArray(entry?.resources)
          ? entry.resources
          : [];
    const entryMatches =
      typeof entry === "string"
        ? ["<all_urls>"]
        : Array.isArray(entry?.matches)
          ? entry.matches
          : [];
    const broadMatch = entryMatches.some(isBroadHostMatch);

    for (const pattern of resources) {
      if (typeof pattern !== "string") continue;
      if (!pattern.includes("*")) {
        registerEntrypoint(pattern, "web_accessible_resources", "web_accessible_resources", false);
      }
      const re = globToRegex(pattern);
      for (const path of allPaths) {
        if (re.test(path)) {
          addContext(contextMap, path, "WAR");
          if (broadMatch && /\.(js|mjs|cjs|html?)$/i.test(path)) {
            hasBroadWarScriptOrHtml = true;
          }
        }
      }
    }
  }

  // 6a. Propagate manifest-declared HTML contexts (UI, SANDBOX, SW background.page, etc.) to <script src="...">
  for (const entry of rawEntries) {
    if (entry.isBinary || !entry.content || !/\.html?$/i.test(entry.path)) continue;
    const htmlContexts = contextMap.get(entry.path);
    if (htmlContexts && htmlContexts.size > 0) {
      const nonWarContexts = new Set([...htmlContexts].filter((c) => c !== "WAR"));
      const contextsToPropagate = nonWarContexts.size > 0 ? nonWarContexts : htmlContexts;
      propagateHtmlScriptContexts(entry.path, entry.content, contextsToPropagate, contextMap);
    }
  }

  // 6b. Tag remaining non-vendor/non-meta extension HTML pages (no context yet or only WAR) as UI
  for (const entry of rawEntries) {
    if (entry.isBinary || !/\.html?$/i.test(entry.path)) continue;
    if (isVendorDirPath(entry.path) || isMetaPath(entry.path)) continue;

    const existing = contextMap.get(entry.path);
    const hasOnlyNoOrWarContext =
      !existing || existing.size === 0 || (existing.size === 1 && existing.has("WAR"));

    if (hasOnlyNoOrWarContext) {
      addContext(contextMap, entry.path, "UI");
      if (entry.content) {
        propagateHtmlScriptContexts(entry.path, entry.content, new Set(["UI"]), contextMap);
      }
    }
  }

  // 6c. Bounded Vite/CRXJS thin-loader ESM & importScripts propagation (SW, CS_ISOLATED, CS_MAIN)
  propagateThinLoaderContexts(contextMap, entriesByPath, manifestDeclaredPaths);

  // 6d. Enforce strict primary-context precedence ordering on every entry in contextMap
  for (const [path, ctxSet] of contextMap.entries()) {
    contextMap.set(path, new Set(sortContextsByPrecedence(ctxSet)));
  }

  // 7. Collect Permissions, Optional Host Permissions, Settings Overrides & DNR Rulesets
  const rawPermissions = Array.isArray(manifest.permissions) ? manifest.permissions : [];
  const rawHostPermissions = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];
  const optionalPermissions = Array.isArray(manifest.optional_permissions)
    ? manifest.optional_permissions.filter((p) => typeof p === "string")
    : [];
  const optionalHostPermissions = Array.isArray(manifest.optional_host_permissions)
    ? manifest.optional_host_permissions.filter((p) => typeof p === "string")
    : [];

  const apiPermissions = [];
  const hostPermissions = [...rawHostPermissions.filter((p) => typeof p === "string")];

  for (const p of rawPermissions) {
    if (typeof p !== "string") continue;
    if (p.includes("://") || p === "<all_urls>") {
      hostPermissions.push(p);
    } else {
      apiPermissions.push(p);
    }
  }

  const dnrRulePaths = [];
  for (const resource of manifest.declarative_net_request?.rule_resources ?? []) {
    if (typeof resource?.path === "string" && resource.path.trim()) {
      const normalized = normalizePath(resource.path);
      dnrRulePaths.push(normalized);
      registerEntrypoint(resource.path, "declarative_net_request", "declarative_net_request", false);
    }
  }

  const settingsOverrides =
    manifest.chrome_settings_overrides && typeof manifest.chrome_settings_overrides === "object"
      ? manifest.chrome_settings_overrides
      : null;

  // 8. Core Manifest Findings (with exact line numbers inside formatted manifest.json)
  const pushFinding = (severity, ruleId, message, manifestKey, valueHint = null) => {
    findings.push({
      severity,
      ruleId,
      file: "manifest.json",
      line: findManifestKeyLine(formattedManifestText, manifestKey, valueHint),
      context: "SW",
      message,
    });
  };

  if (apiPermissions.includes("debugger") || apiPermissions.includes("proxy")) {
    const flagged = apiPermissions.filter((p) => p === "debugger" || p === "proxy");
    pushFinding(
      "CRITICAL",
      "MANIFEST_DEBUGGER_OR_PROXY",
      `High-impact permission requested (${flagged.join(", ")}) enabling full traffic interception or tab debugging.`,
      "permissions",
      flagged[0]
    );
  }

  if (settingsOverrides) {
    const overriddenKeys = ["homepage", "search_provider", "startup_pages"].filter(
      (k) => settingsOverrides[k] !== undefined
    );
    if (overriddenKeys.length > 0) {
      pushFinding(
        "HIGH",
        "MANIFEST_SETTINGS_OVERRIDE",
        `chrome_settings_overrides modifies browser settings (${overriddenKeys.join(", ")}) — review strictly against Chrome Web Store hijack policy.`,
        "chrome_settings_overrides",
        overriddenKeys[0]
      );
    }
  }

  const extMatches = manifest.externally_connectable?.matches ?? [];
  if (Array.isArray(extMatches) && extMatches.some(isBroadHostMatch)) {
    pushFinding(
      "HIGH",
      "MANIFEST_BROAD_EXTERNALLY_CONNECTABLE",
      "externally_connectable allows broad web origins to send messages directly to the extension.",
      "externally_connectable"
    );
  }

  const hasBroadHosts = hostPermissions.some(isBroadHostMatch);
  const sensitiveMatched = apiPermissions.filter((p) => SENSITIVE_PERMISSIONS.has(p));
  if (hasBroadHosts && sensitiveMatched.length > 0) {
    const hostKey = rawHostPermissions.length > 0 ? "host_permissions" : "permissions";
    pushFinding(
      "HIGH",
      "MANIFEST_HIGH_PRIV_HOST_COMBO",
      `Broad host access combined with sensitive permissions (${sensitiveMatched.join(", ")}).`,
      hostKey
    );
  }

  if (optionalHostPermissions.some(isBroadHostMatch)) {
    const combinedSensitive = [...apiPermissions, ...optionalPermissions].filter((p) =>
      SENSITIVE_PERMISSIONS.has(p)
    );
    pushFinding(
      combinedSensitive.length > 0 ? "HIGH" : "MEDIUM",
      "MANIFEST_BROAD_OPTIONAL_HOSTS",
      combinedSensitive.length > 0
        ? `optional_host_permissions can request broad host access alongside sensitive permissions (${[...new Set(combinedSensitive)].join(", ")}).`
        : "optional_host_permissions declares broad host patterns (<all_urls> / *://*/*).",
      "optional_host_permissions"
    );
  }

  const cspStrings = collectCspStrings(manifest.content_security_policy);
  for (const csp of cspStrings) {
    if (/'unsafe-eval'|'unsafe-inline'|http:\/\/|https:\/\//i.test(csp)) {
      pushFinding(
        "HIGH",
        "MANIFEST_UNSAFE_CSP",
        `Relaxed Content Security Policy detected: "${csp.slice(0, 140)}".`,
        "content_security_policy"
      );
      break;
    }
  }

  if (hasMainWorldCs) {
    pushFinding(
      "MEDIUM",
      "MANIFEST_MAIN_WORLD_CS",
      'content_scripts injects code into "world": "MAIN" (shared with untrusted page JS).',
      "content_scripts",
      "MAIN"
    );
  }

  if (sandboxPages.length > 0) {
    pushFinding(
      "MEDIUM",
      "MANIFEST_SANDBOX_PAGES",
      `Extension declares sandboxed pages (${sandboxPages.join(", ")}) where eval/dynamic execution is permitted.`,
      "sandbox"
    );
  }

  if (hasBroadWarScriptOrHtml) {
    pushFinding(
      "MEDIUM",
      "MANIFEST_BROAD_WAR",
      "web_accessible_resources exposes executable JS/HTML files to broad web origins.",
      "web_accessible_resources"
    );
  }

  if (manifest.manifest_version === 2) {
    pushFinding(
      "LOW",
      "MANIFEST_MV2_LEGACY",
      "Extension uses legacy Manifest V2.",
      "manifest_version"
    );
  }

  for (const ep of declaredEntrypoints) {
    if (!ep.exists) {
      findings.push({
        severity: "LOW",
        ruleId: "MANIFEST_MISSING_ENTRYPOINT",
        file: "manifest.json",
        line: ep.manifestLine,
        context: "SW",
        message: `Manifest entrypoint "${ep.path}" (${ep.role}) was not found in the unpacked package.`,
      });
    }
  }

  return {
    contextMap,
    findings,
    manifestDeclaredPaths,
    manifestSummary: {
      name: resolvedName,
      rawName,
      description: resolvedDescription,
      version: typeof manifest.version === "string" ? manifest.version : "0.0.0",
      manifestVersion: manifest.manifest_version ?? null,
      defaultLocale: locale,
      permissions: [...new Set(apiPermissions)],
      optionalPermissions: [...new Set(optionalPermissions)],
      hostPermissions: [...new Set(hostPermissions)],
      optionalHostPermissions: [...new Set(optionalHostPermissions)],
      externallyConnectable: manifest.externally_connectable ?? null,
      chromeSettingsOverrides: settingsOverrides,
      contentScriptMatches: [...contentScriptMatches],
      dnrRulePaths: [...new Set(dnrRulePaths)],
      manifestEntrypoints: declaredEntrypoints,
    },
  };
}