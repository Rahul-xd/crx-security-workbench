const JS_EXT_RE = /\.(js|mjs|cjs)$/i;
const PERM_COUNT_CAP_PER_FILE = 200;

function makeUnambiguousRule(namespace, extra = {}) {
  return {
    isImplicit: false,
    regexPattern: `\\b(?:chrome|browser)\\.${namespace}\\b|\\.${namespace}\\b`,
    ...extra,
  };
}

function makeMethodGuardedRule(namespace, methodsPattern, extra = {}) {
  return {
    isImplicit: false,
    regexPattern: `\\b(?:chrome|browser)\\.${namespace}\\b|\\.${namespace}\\.(?:${methodsPattern})\\b`,
    ...extra,
  };
}

const EXPLICIT_PERMISSION_RULES = {
  // Implicit / behavioral permissions (no direct chrome.<perm> JS API call)
  activeTab: {
    isImplicit: true,
    implicitReason: "Grants temporary host access on user gesture (no dedicated JS API namespace).",
    regexPattern:
      "\\b(?:chrome|browser)\\.(?:tabs|scripting)\\.(?:executeScript|insertCSS|captureVisibleTab|sendMessage)\\b|\\.(?:tabs|scripting)\\.(?:executeScript|insertCSS|captureVisibleTab|sendMessage)\\b",
  },
  unlimitedStorage: {
    isImplicit: true,
    implicitReason: "Removes storage quota limits on chrome.storage / IndexedDB (no dedicated JS API).",
    regexPattern:
      "\\b(?:chrome|browser)\\.storage\\b|\\.storage\\.(?:local|sync|session|managed)\\.(?:get|set|remove|clear|getBytesInUse|setAccessLevel)\\b|\\.storage\\.onChanged\\b|indexedDB",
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
  declarativeNetRequest: makeUnambiguousRule("declarativeNetRequest", {
    includesDnrStatic: true,
  }),
  declarativeNetRequestWithHostAccess: makeUnambiguousRule("declarativeNetRequest", {
    includesDnrStatic: true,
  }),
  declarativeNetRequestFeedback: {
    isImplicit: false,
    includesDnrStatic: true,
    regexPattern:
      "\\b(?:chrome|browser)\\.declarativeNetRequest\\.(?:getMatchedRules|onRuleMatchedDebug)\\b|\\.declarativeNetRequest\\.(?:getMatchedRules|onRuleMatchedDebug)\\b",
  },

  // Unambiguous Chrome namespaces (safe to match polyfill/bundler wrappers directly via .<ns>)
  contextMenus: makeUnambiguousRule("contextMenus"),
  webNavigation: makeUnambiguousRule("webNavigation"),
  webRequest: makeUnambiguousRule("webRequest"),
  webRequestBlocking: makeUnambiguousRule("webRequest"),
  sidePanel: makeUnambiguousRule("sidePanel"),
  offscreen: makeUnambiguousRule("offscreen"),
  browsingData: makeUnambiguousRule("browsingData"),
  tabCapture: makeUnambiguousRule("tabCapture"),
  desktopCapture: makeUnambiguousRule("desktopCapture"),
  pageCapture: makeUnambiguousRule("pageCapture"),
  topSites: makeUnambiguousRule("topSites"),
  userScripts: makeUnambiguousRule("userScripts"),
  contentSettings: makeUnambiguousRule("contentSettings"),
  privacy: makeUnambiguousRule("privacy"),
  sessions: makeUnambiguousRule("sessions"),

  // Ambiguous namespaces guarded by real Chrome API methods/events on wrapper receivers
  storage: {
    isImplicit: false,
    regexPattern:
      "\\b(?:chrome|browser)\\.storage\\b|\\.storage\\.(?:local|sync|session|managed)\\.(?:get|set|remove|clear|getBytesInUse|setAccessLevel)\\b|\\.storage\\.onChanged\\b",
  },
  cookies: {
    isImplicit: false,
    regexPattern:
      "\\b(?:chrome|browser)\\.cookies\\b|\\.cookies\\.(?:getAll|getAllCookieStores|onChanged)\\b|\\.cookies\\.(?:get|set|remove)\\s*\\((?!\\s*[\"'`])",
  },
  history: makeMethodGuardedRule(
    "history",
    "search|getVisits|addUrl|deleteUrl|deleteRange|deleteAll|onVisited|onVisitRemoved"
  ),
  idle: makeMethodGuardedRule(
    "idle",
    "queryState|setDetectionInterval|getAutoLockDelay|onStateChanged"
  ),
  search: {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.search\\b|\\.search\\.query\\s*\\(",
  },
  tabs: makeMethodGuardedRule(
    "tabs",
    "query|create|remove|sendMessage|connect|executeScript|insertCSS|captureVisibleTab|getCurrent|reload|onUpdated|onRemoved|onActivated|onCreated"
  ),
  notifications: makeMethodGuardedRule(
    "notifications",
    "create|update|clear|getAll|getPermissionLevel|onClicked|onClosed|onButtonClicked"
  ),
  downloads: makeMethodGuardedRule(
    "downloads",
    "download|search|pause|resume|cancel|erase|open|show|showDefaultFolder|removeFile|acceptDanger|setShelfEnabled|setUiOptions|onCreated|onChanged|onErased"
  ),
  scripting: makeMethodGuardedRule(
    "scripting",
    "executeScript|insertCSS|removeCSS|registerContentScripts|unregisterContentScripts|getRegisteredContentScripts|updateContentScripts"
  ),
  alarms: makeMethodGuardedRule("alarms", "create|get|getAll|clear|clearAll|onAlarm"),
  bookmarks: makeMethodGuardedRule(
    "bookmarks",
    "get|getChildren|getRecent|getTree|getSubTree|search|create|move|update|remove|removeTree|onCreated|onRemoved|onChanged|onMoved|onChildrenReordered|onImportBegan|onImportEnded"
  ),
  identity: makeMethodGuardedRule(
    "identity",
    "getAccounts|getAuthToken|getProfileUserInfo|removeCachedAuthToken|clearAllCachedAuthTokens|launchWebAuthFlow|getRedirectURL|onSignInChanged"
  ),
  management: makeMethodGuardedRule(
    "management",
    "getAll|get|getSelf|getPermissionWarningsById|getPermissionWarningsByManifest|setEnabled|uninstall|uninstallSelf|launchApp|createAppShortcut|setLaunchType|generateAppForLink|onInstalled|onUninstalled|onEnabled|onDisabled"
  ),
  proxy: makeMethodGuardedRule("proxy", "settings|onProxyError"),
  debugger: makeMethodGuardedRule(
    "debugger",
    "attach|detach|sendCommand|getTargets|onEvent|onDetach"
  ),
  nativeMessaging: {
    isImplicit: false,
    regexPattern:
      "\\b(?:chrome|browser)\\.runtime\\.(?:connectNative|sendNativeMessage)\\b|\\.runtime\\.(?:connectNative|sendNativeMessage)\\b",
  },
  favicon: {
    isImplicit: false,
    regexPattern:
      "_favicon\\/|\\b(?:chrome|browser)\\.runtime\\.getURL\\s*\\(\\s*[\"']\\/?_favicon|\\.runtime\\.getURL\\s*\\(\\s*[\"']\\/?_favicon",
  },

  // Dotted sub-permissions
  "downloads.open": {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.downloads\\.open\\b|\\.downloads\\.open\\b",
  },
  "downloads.shelf": {
    isImplicit: false,
    regexPattern:
      "\\b(?:chrome|browser)\\.downloads\\.setShelfEnabled\\b|\\.downloads\\.setShelfEnabled\\b",
  },
  "downloads.ui": {
    isImplicit: false,
    regexPattern:
      "\\b(?:chrome|browser)\\.downloads\\.setUiOptions\\b|\\.downloads\\.setUiOptions\\b",
  },
  "system.cpu": {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.system\\.cpu\\b|\\.system\\.cpu\\b",
  },
  "system.memory": {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.system\\.memory\\b|\\.system\\.memory\\b",
  },
  "system.storage": {
    isImplicit: false,
    regexPattern: "\\b(?:chrome|browser)\\.system\\.storage\\b|\\.system\\.storage\\b",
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

  const escaped = escapeRegex(perm);
  const regexPattern = perm.includes(".")
    ? `\\b(?:chrome|browser)\\.${escaped}\\b|\\.${escaped}\\b`
    : `\\b(?:chrome|browser)\\.${escaped}\\b`;

  return {
    permission: perm,
    regexPattern,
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
  const uniquePerms = [
    ...new Set((permissions ?? []).filter((p) => typeof p === "string" && p.trim())),
  ];
  const usageMap = {};

  if (uniquePerms.length === 0) {
    return usageMap;
  }

  // Scan core non-vendor/non-locale/non-meta JS files (plus any force-scanned JS files)
  const targetJsFiles = (files ?? []).filter((f) => {
    if (!f || f.isBinary || !f.content || !JS_EXT_RE.test(f.path)) return false;
    if (f.forceScanned || f.isManifestEntrypoint) return true;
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