export const DEFAULT_IGNORE_GLOBS = "*.map, _metadata/**, package-lock.json, yarn.lock, pnpm-lock.yaml";

const LOCK_FILES = new Set([
  ".ds_store",
  "thumbs.db",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
]);

const META_DIR_RE = /(?:^|\/)_metadata\//i;

const LOCALE_DIR_RE = /(?:^|\/)(?:_?locales?|localization|i18n|translations?)\//i;
const LOCALE_JSON_RE = /(?:^|\/)(?:locales?|translations?|i18n)\.json$/i;
const HASHED_LOCALE_CHUNK_RE =
  /(?:^|\/)(?:ar|bg|ca|cs|da|de|el|en|es|et|fa|fi|fr|he|hi|hr|hu|id|it|ja|ko|lt|lv|ms|nb|nl|no|pl|pt|ro|ru|sk|sl|sr|sv|th|tr|uk|vi|zh)(?:[-_][a-z]{2})?-[A-Za-z0-9_-]{6,}\.m?js$/i;
const DEFAULT_LOCALE_CHUNK_RE = /(?:^|\/)defaultLocale-[A-Za-z0-9_-]+\.m?js$/i;

const VENDOR_DIR_RE =
  /(?:^|\/)(?:vendor|third[-_]?party|node_modules|bower_components|\.git|__macosx)\//i;

const VENDOR_FILE_RE =
  /(?:^|\/)(?:jquery(?:[-_.][a-z0-9.]+)?|knockout(?:[-_.][a-z0-9.]+)?|require(?:\.min|-text|-json|-css)?|lodash|underscore|moment|dayjs|axios|react(?:-dom)?|vue|angular|bootstrap|perfect-scrollbar|i18next(?:ko)?|rsvp|crypto-js|popper|dexie|pako|jszip|gsap|mermaid|katex|elk|cytoscape|dagre|graphlib|cose-bilkent|rough\.esm|highlight\.js|prism|monaco|pdf\.worker|lottie|three|chart\.js|echarts|codemirror|chunk-[A-Z0-9]{8}-|[a-z0-9_-]*diagram-[A-Z0-9]{6,}-[A-Za-z0-9_-]{6,}|.*-definition-[A-Z0-9]{6,}-[A-Za-z0-9_-]{6,}|(?:abnf|ebnf|railroad|cynefin|treemap|treeView|wardley|swimlanes|gitGraph|sankey|venn|gantt|quadrant|radar|packet|pie|xychart|kanban|mindmap|timeline|ishikawa|usecase|requirement|eventmodeling|architecture|info|sizeCapture)-[A-Z0-9]{6,}-[A-Za-z0-9_-]{6,})\.m?js$/i;

const HASHED_VENDOR_FILE_RE =
  /(?:^|\/)(?:pdf\.worker|(?:(?:vue\d?|react)[-_.]?)?lottie|monaco|tesseract)(?:[-_.][A-Za-z0-9._-]+)*\.(?:m?js|cjs)$/i;

const REPEATED_CHUNK_RE = /(?:^|\/)(format|source)-[A-Za-z0-9_-]{6,}\.m?js$/i;

const VENDOR_HEADER_BANNER_RE =
  /\/\*!\s*(?:React|jQuery|Lodash|Underscore|Moment|Day\.js|Axios|Vue|Angular|Bootstrap|CodeMirror|Monaco|KaTeX|Mermaid|Three\.js|Chart\.js|GSAP|JSZip|Pako|Dexie|Popper|CryptoJS|Highlight\.js|Prism)/i;

// Obfuscation indicators
const OBF_HEX_IDENT_RE = /\b_0x[a-f0-9]{4,}\b/gi;
const OBF_HEX_ESCAPE_RUN_RE = /(?:\\x[0-9a-fA-F]{2}){6,}/g;
const OBF_UNICODE_ESCAPE_RUN_RE = /(?:\\u[0-9a-fA-F]{4}){5,}/g;
const OBF_CHARCODE_CHAIN_RE = /String\.fromCharCode\s*\((?:\s*\d+\s*,){5,}/g;
const OBF_DYNAMIC_ATOB_RE = /\b(?:eval|Function)\s*\([\s\S]{0,60}\batob\s*\(/;

// Active-capability Trojan vendor/locale API detectors (avoids false positives on typeof chrome / lastError)
const TROJAN_PATTERNS = [
  {
    label: "chrome.cookies",
    re: /\b(?:chrome|browser)\s*\.\s*cookies\s*\.\s*(?:get|getAll|set|remove)\b/,
  },
  {
    label: "chrome.scripting",
    re: /\b(?:chrome|browser)\s*\.\s*scripting\s*\.\s*(?:executeScript|registerContentScripts|insertCSS)\b/,
  },
  {
    label: "chrome.declarativeNetRequest",
    re: /\b(?:chrome|browser)\s*\.\s*declarativeNetRequest\s*\.\s*(?:updateDynamicRules|updateSessionRules|updateEnabledRulesets)\b/,
  },
  {
    label: "chrome.webRequest",
    re: /\b(?:chrome|browser)\s*\.\s*webRequest\s*\.\s*on(?:BeforeRequest|BeforeSendHeaders|HeadersReceived)\b/,
  },
  {
    label: "chrome.debugger/proxy",
    re: /\b(?:chrome|browser)\s*\.\s*(?:debugger|proxy)\s*\.\s*(?:attach|sendCommand|settings)\b/,
  },
  {
    label: "chrome.history/downloads",
    re: /\b(?:chrome|browser)\s*\.\s*(?:history|downloads)\s*\.\s*(?:search|download|getVisits)\b/,
  },
  {
    label: "chrome.tabs.executeScript/update",
    re: /\b(?:chrome|browser)\s*\.\s*tabs\s*\.\s*(?:executeScript|update|captureVisibleTab)\b/,
  },
  {
    label: "chrome.runtime.messaging",
    re: /\b(?:chrome|browser)\s*\.\s*runtime\s*\.\s*(?:sendMessage|onMessage|connect|onConnect|sendNativeMessage|setUninstallURL)\b/,
  },
  {
    label: "chrome.storage.set",
    re: /\b(?:chrome|browser)\s*\.\s*storage\s*\.\s*(?:local|sync|session)\s*\.\s*set\b/,
  },
];

const TROJAN_DYNAMIC_EXEC_RE = /\b(?:eval\s*\(|new\s+Function\s*\()/;
const TROJAN_NETWORK_RE = /\b(?:fetch\s*\(|XMLHttpRequest\b|WebSocket\b|navigator\s*\.\s*sendBeacon\s*\()/;

const HIGH_ENTROPY_THRESHOLD = 5.7;
const ENTROPY_SAMPLE_MAX_CHARS = 65536;
const JS_EXT_RE = /\.(js|mjs|cjs|ts|jsx|tsx)$/i;
const PAGE_OR_STYLE_EXT_RE = /\.(html?|css|svg|xml)$/i;

export function isMetaPath(path) {
  if (!path) return false;
  const baseLower = path.split("/").pop().toLowerCase();
  return META_DIR_RE.test(path) || path.toLowerCase().endsWith(".map") || LOCK_FILES.has(baseLower);
}

export function isLocalePath(path) {
  if (!path) return false;
  return (
    LOCALE_DIR_RE.test(path) ||
    LOCALE_JSON_RE.test(path) ||
    HASHED_LOCALE_CHUNK_RE.test(path) ||
    DEFAULT_LOCALE_CHUNK_RE.test(path)
  );
}

export function isVendorDirPath(path) {
  if (!path) return false;
  return VENDOR_DIR_RE.test(path);
}

export function isVendorFilePath(path) {
  if (!path) return false;
  return VENDOR_FILE_RE.test(path) || HASHED_VENDOR_FILE_RE.test(path);
}

/**
 * Flags repeated generated chunks (5+ files matching format-*.js / source-*.js).
 */
export function detectRepeatedChunkPaths(allPaths) {
  const matched = [];
  for (const p of allPaths ?? []) {
    if (REPEATED_CHUNK_RE.test(p)) {
      matched.push(p);
    }
  }
  return matched.length >= 5 ? new Set(matched) : new Set();
}

export function computeShannonEntropy(text) {
  if (!text || text.length === 0) return 0;

  const sample =
    text.length > ENTROPY_SAMPLE_MAX_CHARS
      ? text.slice(0, ENTROPY_SAMPLE_MAX_CHARS)
      : text;
  const len = sample.length;
  const freq = new Map();

  for (let i = 0; i < len; i++) {
    const code = sample.charCodeAt(i);
    freq.set(code, (freq.get(code) || 0) + 1);
  }

  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }

  return Math.round(entropy * 100) / 100;
}

export function detectObfuscation(text) {
  if (!text || text.length < 120) {
    return { isObfuscated: false, reasons: [] };
  }

  const sample = text.length > 262144 ? text.slice(0, 262144) : text;
  const reasons = [];

  const hexIdents = sample.match(OBF_HEX_IDENT_RE);
  if (hexIdents && hexIdents.length >= 4) {
    reasons.push(`_0x-identifiers(${hexIdents.length})`);
  }

  const hexEscapes = sample.match(OBF_HEX_ESCAPE_RUN_RE);
  if (hexEscapes && hexEscapes.length >= 2) {
    reasons.push(`hex-escape-runs(${hexEscapes.length})`);
  }

  const unicodeEscapes = sample.match(OBF_UNICODE_ESCAPE_RUN_RE);
  if (unicodeEscapes && unicodeEscapes.length >= 2) {
    reasons.push(`unicode-escape-runs(${unicodeEscapes.length})`);
  }

  const charCodes = sample.match(OBF_CHARCODE_CHAIN_RE);
  if (charCodes && charCodes.length >= 1) {
    reasons.push("fromCharCode-chain");
  }

  if (OBF_DYNAMIC_ATOB_RE.test(sample)) {
    reasons.push("eval/Function+atob");
  }

  return {
    isObfuscated: reasons.length > 0,
    reasons,
  };
}

/**
 * Scans vendor/locale/ignored JS files for active Chrome extension APIs or eval+network payloads.
 */
export function detectTrojanApis(content) {
  if (!content || content.length === 0) {
    return { hasTrojanApi: false, matches: [] };
  }

  const matches = [];
  for (const rule of TROJAN_PATTERNS) {
    if (rule.re.test(content)) {
      matches.push(rule.label);
    }
  }

  if (TROJAN_DYNAMIC_EXEC_RE.test(content) && TROJAN_NETWORK_RE.test(content)) {
    matches.push("eval/Function+network");
  }

  return {
    hasTrojanApi: matches.length > 0,
    matches,
  };
}

function globTokenToRegex(rawGlob) {
  const token = String(rawGlob || "")
    .trim()
    .replace(/\\/g, "/")
    .replace(/^\.?\//, "");
  if (!token) return null;

  let regexStr = "";
  let i = 0;
  while (i < token.length) {
    const ch = token[i];
    if (ch === "*" && token[i + 1] === "*") {
      if (token[i + 2] === "/") {
        regexStr += "(?:.*/)?";
        i += 3;
      } else {
        regexStr += ".*";
        i += 2;
      }
    } else if (ch === "*") {
      regexStr += "[^/]*";
      i += 1;
    } else if (ch === "?") {
      regexStr += "[^/]";
      i += 1;
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regexStr += `\\${ch}`;
      i += 1;
    } else {
      regexStr += ch;
      i += 1;
    }
  }

  // If the glob has no slash (e.g. "*.map"), match either full path or basename
  const finalPattern = token.includes("/") ? `^${regexStr}$` : `(?:^|/)${regexStr}$`;
  try {
    return new RegExp(finalPattern, "i");
  } catch {
    return null;
  }
}

export function parseIgnoreGlobs(globInput) {
  if (!globInput) return [];
  const rawTokens = Array.isArray(globInput)
    ? globInput
    : String(globInput).split(/[\n,]+/);

  const compiled = [];
  for (const token of rawTokens) {
    const re = globTokenToRegex(token);
    if (re) compiled.push(re);
  }
  return compiled;
}

export function matchesIgnoreGlobs(filePath, compiledGlobs) {
  if (!filePath || !compiledGlobs || compiledGlobs.length === 0) return false;
  for (let i = 0; i < compiledGlobs.length; i++) {
    if (compiledGlobs[i].test(filePath)) return true;
  }
  return false;
}

function hasVendorMinifiedBanner(content) {
  if (!content || content.length < 200000) return false;
  const head = content.slice(0, 1500);
  if (!VENDOR_HEADER_BANNER_RE.test(head)) return false;
  const lineCount = content.split("\n").length;
  return content.length / Math.max(lineCount, 1) > 1200;
}

/**
 * Classifies a file for vendor/locale/meta noise, entropy, obfuscation, and Trojan API signals.
 */
export function classifyFile(entry, options = {}) {
  const { repeatedChunkPaths = new Set(), compiledGlobs = [] } = options;
  const path = entry.path || "";
  const isBinary = Boolean(entry.isBinary);
  const content = isBinary ? "" : entry.content ?? "";
  const isJs = !isBinary && JS_EXT_RE.test(path);

  const isMeta = isMetaPath(path);
  const isLocale = isLocalePath(path);
  const isIgnoredByGlob = path !== "manifest.json" && matchesIgnoreGlobs(path, compiledGlobs);

  let isVendor = false;
  let noiseReason = null;

  if (isVendorDirPath(path)) {
    isVendor = true;
    noiseReason = "vendor-dir";
  } else if (isVendorFilePath(path)) {
    isVendor = true;
    noiseReason = "vendor-file";
  } else if (repeatedChunkPaths.has(path)) {
    isVendor = true;
    noiseReason = "generated-chunk";
  } else if (isJs && hasVendorMinifiedBanner(content)) {
    isVendor = true;
    noiseReason = "vendor-header";
  } else if (isLocale) {
    noiseReason = "locale";
  } else if (isMeta) {
    noiseReason = "meta";
  } else if (isIgnoredByGlob) {
    noiseReason = "custom-glob";
  }

  const entropy = !isBinary && content.length > 0 ? computeShannonEntropy(content) : 0;
  const highEntropy = isJs && content.length >= 512 && entropy > HIGH_ENTROPY_THRESHOLD;

  const obf = isJs && !isVendor && !isLocale ? detectObfuscation(content) : { isObfuscated: false, reasons: [] };

  // Run active-capability Trojan check whenever a JS file would otherwise be treated as vendor/locale/ignored noise
  const shouldCheckTrojan = isJs && (isVendor || isLocale || isMeta || isIgnoredByGlob);
  const trojan = shouldCheckTrojan
    ? detectTrojanApis(content)
    : { hasTrojanApi: false, matches: [] };

  return {
    isVendor,
    isLocale,
    isMeta,
    isIgnoredByGlob,
    noiseReason,
    entropy,
    highEntropy,
    isObfuscated: obf.isObfuscated,
    obfuscationReasons: obf.reasons,
    hasTrojanApi: trojan.hasTrojanApi,
    trojanMatches: trojan.matches,
  };
}

/**
 * Assigns each file to one of the 5 priority Explorer sections:
 * 1. manifest_dnr
 * 2. core_scripts
 * 3. pages_styles
 * 4. vendor
 * 5. noise_assets
 */
export function assignPriorityGroup(file, dnrRuleSet) {
  const path = file.path || "";

  if (path === "manifest.json" || (dnrRuleSet && dnrRuleSet.has(path))) {
    return "manifest_dnr";
  }

  if (file.isBinary) {
    return "noise_assets";
  }

  if (/\.svg$/i.test(path)) {
    return "noise_assets";
  }

  if (file.isLocale || file.isMeta) {
    return "noise_assets";
  }

  if (file.isManifestEntrypoint && JS_EXT_RE.test(path)) {
    return "core_scripts";
  }

  if (file.isVendor || file.isIgnoredByGlob) {
    return "vendor";
  }

  if (JS_EXT_RE.test(path)) {
    return "core_scripts";
  }

  if (PAGE_OR_STYLE_EXT_RE.test(path) || path.toLowerCase().endsWith(".json")) {
    return "pages_styles";
  }

  return "noise_assets";
}