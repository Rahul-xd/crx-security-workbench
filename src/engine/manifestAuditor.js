import { stripBom } from "./crxUnpacker.js";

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

const SCRIPT_SRC_RE = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;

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
 * Strips JSONC comments (// and /* *\/) outside string literals and removes trailing commas.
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
      // Preserve line breaks inside block comments
      const commentBody = rawText.slice(i, end + 2);
      const newlineCount = (commentBody.match(/\n/g) || []).length;
      out += "\n".repeat(newlineCount);
      i = end + 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  // Remove trailing commas before closing ] or }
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
    // Stop searching once the next top-level key starts
    if (i > keyLine - 1 && /^  "[^"]+":/.test(lines[i])) break;
    if (lines[i].includes(valueNeedle)) {
      return i + 1;
    }
  }

  return keyLine;
}

function addContext(contextMap, rawPath, ctx) {
  const clean = normalizePath(rawPath);
  if (!clean) return;
  if (!contextMap.has(clean)) contextMap.set(clean, new Set());
  contextMap.get(clean).add(ctx);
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
 * Audits manifest.json, resolves __MSG_*__ names from _locales, tags all file contexts,
 * propagates HTML script contexts, collects declared entrypoints for cross-checking,
 * and emits manifest findings pointing to exact line numbers in the formatted manifest.
 */
export function auditManifest(manifest, rawEntries, formattedManifestText = "") {
  const contextMap = new Map();
  const findings = [];
  const entriesByPath = new Map(rawEntries.map((e) => [e.path, e]));
  const allPaths = rawEntries.map((e) => e.path);

  const declaredEntrypoints = [];
  const seenEntrypointKeys = new Set();

  const registerEntrypoint = (rawPath, role, manifestKey) => {
    const clean = normalizePath(rawPath);
    if (!clean || clean.includes("*")) return;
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
    registerEntrypoint(manifest.background.service_worker, "background.service_worker", "background");
  }
  if (manifest.background?.page) {
    addContext(contextMap, manifest.background.page, "SW");
    registerEntrypoint(manifest.background.page, "background.page", "background");
  }
  for (const script of manifest.background?.scripts ?? []) {
    addContext(contextMap, script, "SW");
    registerEntrypoint(script, "background.scripts", "background");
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
      registerEntrypoint(js, isMain ? "content_scripts(MAIN)" : "content_scripts", "content_scripts");
    }
    for (const cssFile of cs.css ?? []) {
      addContext(contextMap, cssFile, ctx);
      registerEntrypoint(cssFile, "content_scripts.css", "content_scripts");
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
      registerEntrypoint(page, role, key);
    }
  }

  // 4. Sandbox Pages
  const sandboxPages = Array.isArray(manifest.sandbox?.pages) ? manifest.sandbox.pages : [];
  for (const page of sandboxPages) {
    addContext(contextMap, page, "SANDBOX");
    registerEntrypoint(page, "sandbox.pages", "sandbox");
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
        registerEntrypoint(pattern, "web_accessible_resources", "web_accessible_resources");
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

  // 6. Propagate HTML contexts (UI, SANDBOX, SW background.page, etc.) to <script src="...">
  for (const entry of rawEntries) {
    if (entry.isBinary || !entry.content || !/\.html?$/i.test(entry.path)) continue;
    const htmlContexts = contextMap.get(entry.path);
    if (htmlContexts && htmlContexts.size > 0) {
      propagateHtmlScriptContexts(entry.path, entry.content, htmlContexts, contextMap);
    }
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
      registerEntrypoint(resource.path, "declarative_net_request", "declarative_net_request");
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

  // Flag declared manifest entrypoints that do not exist in the package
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