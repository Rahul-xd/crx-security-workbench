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
    // Support case-insensitive locale folder matching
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
      const parsed = JSON.parse(entry.content);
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
 * propagates HTML script contexts, and emits manifest-level security findings.
 */
export function auditManifest(manifest, rawEntries) {
  const contextMap = new Map();
  const findings = [];
  const entriesByPath = new Map(rawEntries.map((e) => [e.path, e]));
  const allPaths = rawEntries.map((e) => e.path);

  const { locale, messages } = loadLocaleMessages(manifest, entriesByPath);
  const rawName = typeof manifest.name === "string" ? manifest.name : "Unknown Extension";
  const resolvedName = resolveLocaleMessage(rawName, messages);
  const rawDesc = typeof manifest.description === "string" ? manifest.description : "";
  const resolvedDescription = resolveLocaleMessage(rawDesc, messages);

  // 1. Background Service Worker (MV3) or Background Scripts / Page (MV2)
  if (manifest.background?.service_worker) {
    addContext(contextMap, manifest.background.service_worker, "SW");
  }
  if (manifest.background?.page) {
    addContext(contextMap, manifest.background.page, "SW");
  }
  for (const script of manifest.background?.scripts ?? []) {
    addContext(contextMap, script, "SW");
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
    }
    for (const m of cs.matches ?? []) {
      if (typeof m === "string") contentScriptMatches.add(m);
    }
  }

  // 3. UI Surfaces
  const uiPages = [
    manifest.action?.default_popup,
    manifest.browser_action?.default_popup,
    manifest.page_action?.default_popup,
    manifest.options_page,
    manifest.options_ui?.page,
    manifest.side_panel?.default_path,
    manifest.devtools_page,
    manifest.chrome_url_overrides?.newtab,
    manifest.chrome_url_overrides?.bookmarks,
    manifest.chrome_url_overrides?.history,
  ].filter((p) => typeof p === "string" && p.length > 0);

  for (const page of uiPages) {
    addContext(contextMap, page, "UI");
  }

  // 4. Sandbox Pages
  const sandboxPages = Array.isArray(manifest.sandbox?.pages) ? manifest.sandbox.pages : [];
  for (const page of sandboxPages) {
    addContext(contextMap, page, "SANDBOX");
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

  // 7. Collect Permissions & DNR Ruleset paths
  const rawPermissions = Array.isArray(manifest.permissions) ? manifest.permissions : [];
  const rawHostPermissions = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];
  const optionalPermissions = Array.isArray(manifest.optional_permissions)
    ? manifest.optional_permissions
    : [];

  const apiPermissions = [];
  const hostPermissions = [...rawHostPermissions];

  for (const p of rawPermissions) {
    if (typeof p !== "string") continue;
    if (p.includes("://") || p === "<all_urls>") {
      hostPermissions.push(p);
    } else {
      apiPermissions.push(p);
    }
  }

  const dnrRulePaths = (manifest.declarative_net_request?.rule_resources ?? [])
    .map((r) => normalizePath(r?.path))
    .filter(Boolean);

  // 8. Core Manifest Findings
  const pushFinding = (severity, ruleId, message) => {
    findings.push({
      severity,
      ruleId,
      file: "manifest.json",
      line: 1,
      context: "SW",
      message,
    });
  };

  if (apiPermissions.includes("debugger") || apiPermissions.includes("proxy")) {
    const flagged = apiPermissions.filter((p) => p === "debugger" || p === "proxy");
    pushFinding(
      "CRITICAL",
      "MANIFEST_DEBUGGER_OR_PROXY",
      `High-impact permission requested (${flagged.join(", ")}) enabling full traffic interception or tab debugging.`
    );
  }

  const extMatches = manifest.externally_connectable?.matches ?? [];
  if (Array.isArray(extMatches) && extMatches.some(isBroadHostMatch)) {
    pushFinding(
      "HIGH",
      "MANIFEST_BROAD_EXTERNALLY_CONNECTABLE",
      "externally_connectable allows broad web origins to send messages directly to the extension."
    );
  }

  const hasBroadHosts = hostPermissions.some(isBroadHostMatch);
  const sensitiveMatched = apiPermissions.filter((p) => SENSITIVE_PERMISSIONS.has(p));
  if (hasBroadHosts && sensitiveMatched.length > 0) {
    pushFinding(
      "HIGH",
      "MANIFEST_HIGH_PRIV_HOST_COMBO",
      `Broad host access combined with sensitive permissions (${sensitiveMatched.join(", ")}).`
    );
  }

  const cspStrings = collectCspStrings(manifest.content_security_policy);
  for (const csp of cspStrings) {
    if (/'unsafe-eval'|'unsafe-inline'|http:\/\/|https:\/\//i.test(csp)) {
      pushFinding(
        "HIGH",
        "MANIFEST_UNSAFE_CSP",
        `Relaxed Content Security Policy detected: "${csp.slice(0, 140)}".`
      );
      break;
    }
  }

  if (hasMainWorldCs) {
    pushFinding(
      "MEDIUM",
      "MANIFEST_MAIN_WORLD_CS",
      'content_scripts injects code into "world": "MAIN" (shared with untrusted page JS).'
    );
  }

  if (sandboxPages.length > 0) {
    pushFinding(
      "MEDIUM",
      "MANIFEST_SANDBOX_PAGES",
      `Extension declares sandboxed pages (${sandboxPages.join(", ")}) where eval/dynamic execution is permitted.`
    );
  }

  if (hasBroadWarScriptOrHtml) {
    pushFinding(
      "MEDIUM",
      "MANIFEST_BROAD_WAR",
      "web_accessible_resources exposes executable JS/HTML files to broad web origins."
    );
  }

  if (manifest.manifest_version === 2) {
    pushFinding(
      "LOW",
      "MANIFEST_MV2_LEGACY",
      "Extension uses legacy Manifest V2."
    );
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
      externallyConnectable: manifest.externally_connectable ?? null,
      contentScriptMatches: [...contentScriptMatches],
      dnrRulePaths,
    },
  };
}