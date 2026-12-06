const JS_EXT_RE = /\.(js|mjs|cjs)$/i;
const PERM_COUNT_CAP_PER_FILE = 200;

const EXPLICIT_PERMISSION_RULES = {
  // Implicit / behavioral permissions (no direct chrome.<perm> JS API call)
  activeTab: {
    isImplicit: true,
    implicitReason: "Grants temporary host access on user gesture (no dedicated JS API namespace).",
    regexPattern: "\\b(?:chrome|browser)\\.(?:tabs|scripting)\\.(?:executeScript|insertCSS|captureVisibleTab|sendMessage)\\b",
  },
  unlimitedStorage: {
    isImplicit: true,
    implicitReason: "Removes storage quota limits on chrome.storage / IndexedDB (no dedicated JS API).",
    regexPattern: "\\b(?:chrome|browser)\\.storage\\b|indexedDB",
  },
  background: {
    isImplicit: true,
    implicitReason: "Keeps Chromium process alive in background (no dedicated JS API).",
    regexPattern: "",
  },

  // Web-platform permissions mapped to DOM/Navigator APIs
  clipboardRead: {
    isImplicit: false,
    regexPattern: "navigator\\.clipboard\\.(?:read|readText)\\b|execCommand\\s*\\(\\s*[\"']paste[\"']",
  },
  clipboardWrite: {
    isImplicit: false,
    regexPattern: "navigator\\.clipboard\\.(?:write|writeText)\\b|execCommand\\s*\\(\\s*[\"'](?:copy|cut)[\"']",
  },
  geolocation: {
    isImplicit: false,
    regexPattern: "navigator\\.geolocation\\b",
  },

  // MV3 Declarative Net Request (can be 100% static JSON rulesets OR dynamic JS API calls)
  declarativeNetRequest: {
    isImplicit: false,
    includesDnrStatic: true,
    regexPattern: "\\b(?:chrome|browser)\\.declarativeNetRequest\\b",
  },
  declarativeNetRequestWithHostAccess: {
    isImplicit: false,
    includesDnrStatic: true,
    regexPattern: "\\b(?:chrome|browser)\\.declarativeNetRequest\\b",
  },
  declarativeNetRequestFeedback: {
    isImplicit: false,
    includesDnrStatic: true,
    regexPattern: "\\b(?:chrome|browser)\\.declarativeNetRequest\\.(?:getMatchedRules|onRuleMatchedDebug)\\b",
  },

  // High-sensitivity Chrome API permissions
  cookies: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.cookies\\b",
  },
  scripting: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.scripting\\b",
  },
  webRequest: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.webRequest\\b",
  },
  webRequestBlocking: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.webRequest\\b",
  },
  tabs: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.tabs\\b",
  },
  history: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.history\\b",
  },
  downloads: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.downloads\\b",
  },
  storage: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.storage\\b",
  },
  alarms: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.alarms\\b",
  },
  notifications: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.notifications\\b",
  },
  contextMenus: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.contextMenus\\b",
  },
  offscreen: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.offscreen\\b",
  },
  sidePanel: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.sidePanel\\b",
  },
  debugger: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.debugger\\b",
  },
  proxy: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.proxy\\b",
  },
  nativeMessaging: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.runtime\\.(?:connectNative|sendNativeMessage)\\b",
  },
  identity: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.identity\\b",
  },
  bookmarks: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.bookmarks\\b",
  },
  management: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.management\\b",
  },
  webNavigation: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.webNavigation\\b",
  },
  browsingData: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.browsingData\\b",
  },
  privacy: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.privacy\\b",
  },
  sessions: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.sessions\\b",
  },
  topSites: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.topSites\\b",
  },
  desktopCapture: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.desktopCapture\\b",
  },
  tabCapture: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.tabCapture\\b",
  },
  pageCapture: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.pageCapture\\b",
  },
  userScripts: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.userScripts\\b",
  },
  contentSettings: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.contentSettings\\b",
  },
  favicon: {
    isImplicit: false,
    regexPattern: "_favicon\\/|\\b(?:chrome|browser)\\.runtime\\.getURL\\s*\\(\\s*[\"']\\/?_favicon",
  },
  "system.cpu": {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.system\\.cpu\\b",
  },
  "system.memory": {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.system\\.memory\\b",
  },
  "system.storage": {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.system\\.storage\\b",
  },
};

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Returns the search regex & metadata for any Chrome extension permission name.
 */
export function getPermissionRule(permission) {
  const perm = String(permission ?? "").trim();
  if (!perm) {
    return {
      permission: "",
      regexPattern: "",
      isImplicit: true,
      implicitReason: "",
      includesDnrStatic: false,
    };
  }

  const explicit = EXPLICIT_PERMISSION_RULES[perm];
  if (explicit) {
    return {
      permission: perm,
      regexPattern: explicit.regexPattern ?? "",
      isImplicit: Boolean(explicit.isImplicit),
      implicitReason: explicit.implicitReason ?? "",
      includesDnrStatic: Boolean(explicit.includesDnrStatic),
    };
  }

  return {
    permission: perm,
    regexPattern: `\\b(?:chrome|browser)\\.${escapeRegex(perm)}\\b`,
    isImplicit: false,
    implicitReason: "",
    includesDnrStatic: false,
  };
}

/**
 * Computes lightweight core-JS usage counts (plus static DNR rule counts) for all declared
 * `permissions` and `optional_permissions`. Returns a plain JSON-serializable object map.
 */
export function computePermissionUsageCounts(permissions, files, dnrSummary = null) {
  const uniquePerms = [...new Set((permissions ?? []).filter((p) => typeof p === "string" && p.trim()))];
  const usageMap = {};

  if (uniquePerms.length === 0) {
    return usageMap;
  }

  // Scan core non-vendor/non-locale/non-meta JS files (plus any force-scanned JS files)
  const targetJsFiles = (files ?? []).filter((f) => {
    if (!f || f.isBinary || !f.content || !JS_EXT_RE.test(f.path)) return false;
    if (f.forceScanned) return true;
    return !f.isVendor && !f.isLocale && !f.isMeta && !f.isIgnoredByGlob;
  });

  const staticDnrRuleCount = Number(dnrSummary?.totalRules) || 0;

  for (const perm of uniquePerms) {
    const rule = getPermissionRule(perm);
    let jsCount = 0;
    let fileCount = 0;

    if (rule.regexPattern && !rule.isImplicit) {
      let re = null;
      try {
        re = new RegExp(rule.regexPattern, "g");
      } catch {
        re = null;
      }

      if (re) {
        for (let i = 0; i < targetJsFiles.length; i++) {
          const text = targetJsFiles[i].content;
          re.lastIndex = 0;
          let hitsInFile = 0;
          let match;
          while ((match = re.exec(text)) !== null) {
            hitsInFile += 1;
            if (match[0].length === 0) {
              re.lastIndex += 1;
            }
            if (hitsInFile >= PERM_COUNT_CAP_PER_FILE) break;
          }
          if (hitsInFile > 0) {
            fileCount += 1;
            jsCount += hitsInFile;
          }
        }
      }
    }

    const dnrStaticRules = rule.includesDnrStatic ? staticDnrRuleCount : 0;
    const totalCount = jsCount + dnrStaticRules;

    usageMap[perm] = {
      permission: perm,
      count: totalCount,
      jsCount,
      fileCount,
      dnrStaticRules,
      isImplicit: rule.isImplicit,
      implicitReason: rule.implicitReason,
      regexPattern: rule.regexPattern,
    };
  }

  return usageMap;
}