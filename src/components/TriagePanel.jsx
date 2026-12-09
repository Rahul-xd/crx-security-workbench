import { useEffect, useMemo, useRef, useState } from "react";
import {
  Shield,
  TriangleAlert,
  Globe,
  Search,
  Bookmark,
  Lock,
  X,
  Loader2,
  ChevronDown,
  ChevronUp,
  ChevronRight,
  ListChecks,
  Filter,
  Copy,
  Check,
  Ban,
  ShieldCheck,
  Download,
  Upload,
  Trash2,
  Plus,
  SlidersHorizontal,
  FileCode,
  ExternalLink,
} from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";
import {
  classifyUrls,
  splitUrlForDisplay,
} from "../engine/urlClassifier.js";
import { getContextTooltip } from "../utils/contextMeta.js";

const SENSITIVE_PERMS = new Set([
  "cookies",
  "scripting",
  "declarativeNetRequest",
  "declarativeNetRequestWithHostAccess",
  "webRequest",
  "webRequestBlocking",
  "debugger",
  "proxy",
  "tabs",
  "history",
  "downloads",
  "nativeMessaging",
]);

const RISK_CARD_BORDER = {
  CRITICAL: "border-l-red-500",
  HIGH: "border-l-orange-500",
  MEDIUM: "border-l-amber-500",
  LOW: "border-l-sky-500",
  INFO: "border-l-sky-500",
};

const RISK_PILL = {
  CRITICAL: "wb-badge-critical",
  HIGH: "wb-badge-high",
  MEDIUM: "wb-badge-medium",
  LOW: "wb-badge-info",
  INFO: "wb-badge-info",
};

const CTX_PILL = {
  SW: "wb-ctx-sw",
  CS_ISOLATED: "wb-ctx-cs-iso",
  CS_MAIN: "wb-ctx-cs-main",
  UI: "wb-ctx-ui",
  OFFSCREEN: "wb-ctx-offscreen",
  SANDBOX: "wb-ctx-sandbox",
  WAR: "wb-ctx-war",
  UNKNOWN: "wb-ctx-unknown",
};

const ENTRYPOINT_STATUS_STYLE = {
  INCLUDED: "wb-badge-success",
  SKIPPED: "wb-badge-medium",
  MISSING: "wb-badge-critical",
};

const BOOKMARK_TAG_BADGE = {
  suspicious: "wb-badge-critical",
  todo: "wb-badge-medium",
  benign: "wb-badge-success",
};

const URL_CATEGORY_CARD_BORDER = {
  threat: "border-l-red-500",
  flagged: "border-l-orange-500",
  script: "border-l-amber-500",
  http: "border-l-yellow-500",
  other: "border-l-wb-border",
  safe: "border-l-emerald-500",
};

const URL_CATEGORY_BADGE = {
  threat: "wb-badge-critical",
  flagged: "wb-badge-high",
  script: "wb-badge-medium",
  http: "wb-badge-medium",
  other: "wb-badge-neutral",
  safe: "wb-badge-success",
};

const URL_CATEGORY_FILTERS = [
  { id: "all", label: "All" },
  { id: "threat", label: "Threats" },
  { id: "flagged", label: "Flagged" },
  { id: "script", label: "Scripts" },
  { id: "http", label: "HTTP" },
  { id: "safe", label: "Safe" },
];

const INITIAL_HITS_WHEN_MANY_FILES = 4;
const PAGE_SIZE = 100;

async function copyTextSafe(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall back to execCommand on restricted file:// origins
    }
  }

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  document.body.removeChild(textarea);
  return ok;
}

function triggerJsonDownload(obj, fileName) {
  const blob = new Blob([JSON.stringify(obj, null, 2) + "\n"], {
    type: "application/json;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function extractMatchedRuleFromReason(reason, fallbackHost) {
  const m = String(reason ?? "").match(/"([^"]+)"/);
  return m ? m[1] : fallbackHost;
}

function isNavigableHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (
    !trimmed ||
    /\s/.test(trimmed) ||
    trimmed.includes("*") ||
    trimmed.includes("${")
  ) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      Boolean(parsed.hostname)
    );
  } catch {
    return false;
  }
}

function HopButton({ roleLabel, endpoint, onJump }) {
  return (
    <button
      type="button"
      onClick={() => onJump(endpoint.file, endpoint.line)}
      title={endpoint.snippet || `${endpoint.file}:${endpoint.line}`}
      className="mt-1 flex w-full items-center gap-1.5 rounded border border-wb-border-subtle bg-wb-base px-2 py-1 text-left font-mono text-[11px] text-wb-text transition hover:border-wb-accent hover:bg-wb-accent-soft"
    >
      <span className="w-11 shrink-0 text-[9px] font-bold tracking-wide text-wb-text-muted">
        {roleLabel}
      </span>
      <span className="min-w-0 flex-1 truncate">
        {endpoint.file}:{endpoint.line}{" "}
        <span className="text-wb-text-muted">({endpoint.api})</span>
      </span>
      <span
        title={getContextTooltip(endpoint.context)}
        className={`shrink-0 rounded px-1 py-px text-[9px] font-bold ${
          CTX_PILL[endpoint.context] || CTX_PILL.UNKNOWN
        }`}
      >
        {endpoint.context}
      </span>
    </button>
  );
}

function HighlightedPreview({ preview, matchStart, matchEnd }) {
  const safeText = String(preview ?? "");
  const start = Math.max(0, Math.min(safeText.length, Number(matchStart) || 0));
  const end = Math.max(
    start,
    Math.min(safeText.length, Number(matchEnd) || start)
  );

  if (end <= start) {
    return <span>{safeText}</span>;
  }

  return (
    <span>
      {safeText.slice(0, start)}
      <mark className="wb-mark">{safeText.slice(start, end)}</mark>
      {safeText.slice(end)}
    </span>
  );
}

function FormattedUrlDisplay({ url, isThreat }) {
  const { protoPrefix, authority, rest } = splitUrlForDisplay(url);

  if (!authority) {
    return (
      <span
        className={isThreat ? "text-wb-danger-text" : "text-wb-accent-text"}
      >
        {url}
      </span>
    );
  }

  return (
    <span className="break-all">
      <span className="text-wb-text-muted">{protoPrefix}</span>
      <strong
        className={
          isThreat
            ? "font-bold text-wb-danger-text"
            : "font-bold text-wb-accent-text"
        }
      >
        {authority}
      </strong>
      <span
        className={
          isThreat ? "text-wb-danger-text/80" : "text-wb-text-secondary"
        }
      >
        {rest}
      </span>
    </span>
  );
}

export default function TriagePanel() {
  const report = useWorkbenchStore((s) => s.report);
  const activePath = useWorkbenchStore((s) => s.activePath);
  const rightTab = useWorkbenchStore((s) => s.rightTab);
  const flowsThisFileOnly = useWorkbenchStore((s) => s.flowsThisFileOnly);
  const globalSearchQuery = useWorkbenchStore((s) => s.globalSearchQuery);
  const globalSearchOptions = useWorkbenchStore((s) => s.globalSearchOptions);
  const globalSearchResults = useWorkbenchStore((s) => s.globalSearchResults);
  const isSearching = useWorkbenchStore((s) => s.isSearching);
  const globalSearchError = useWorkbenchStore((s) => s.globalSearchError);
  const urlWatchlist = useWorkbenchStore((s) => s.urlWatchlist);
  const urlWhitelist = useWorkbenchStore((s) => s.urlWhitelist);
  const hideSafeUrls = useWorkbenchStore((s) => s.hideSafeUrls);
  const activePermissionAudit = useWorkbenchStore(
    (s) => s.activePermissionAudit
  );

  const setRightTab = useWorkbenchStore((s) => s.setRightTab);
  const toggleFlowsThisFileOnly = useWorkbenchStore(
    (s) => s.toggleFlowsThisFileOnly
  );
  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);
  const setGlobalSearchQuery = useWorkbenchStore((s) => s.setGlobalSearchQuery);
  const setGlobalSearchOptions = useWorkbenchStore(
    (s) => s.setGlobalSearchOptions
  );
  const runGlobalSearch = useWorkbenchStore((s) => s.runGlobalSearch);
  const clearGlobalSearch = useWorkbenchStore((s) => s.clearGlobalSearch);
  const addWatchlistRule = useWorkbenchStore((s) => s.addWatchlistRule);
  const removeWatchlistRule = useWorkbenchStore((s) => s.removeWatchlistRule);
  const addWhitelistRule = useWorkbenchStore((s) => s.addWhitelistRule);
  const removeWhitelistRule = useWorkbenchStore((s) => s.removeWhitelistRule);
  const importDomainLists = useWorkbenchStore((s) => s.importDomainLists);
  const clearDomainList = useWorkbenchStore((s) => s.clearDomainList);
  const toggleHideSafeUrls = useWorkbenchStore((s) => s.toggleHideSafeUrls);
  const auditPermission = useWorkbenchStore((s) => s.auditPermission);
  const clearPermissionAudit = useWorkbenchStore((s) => s.clearPermissionAudit);
  const activeBookmarks = useWorkbenchStore((s) => s.activeBookmarks);
  const savedBookmarkPackageCount = useWorkbenchStore(
    (s) => s.savedBookmarkPackageCount
  );
  const removeBookmark = useWorkbenchStore((s) => s.removeBookmark);
  const clearCurrentPackageBookmarks = useWorkbenchStore(
    (s) => s.clearCurrentPackageBookmarks
  );
  const clearAllSavedBookmarks = useWorkbenchStore(
    (s) => s.clearAllSavedBookmarks
  );

  const [riskFilter, setRiskFilter] = useState("ALL");
  const [findingSevFilter, setFindingSevFilter] = useState("ALL");
  const [urlFilter, setUrlFilter] = useState("");
  const [urlCategoryFilter, setUrlCategoryFilter] = useState("all");
  const [copiedUrlKey, setCopiedUrlKey] = useState(null);
  const [entrypointsOpen, setEntrypointsOpen] = useState(false);
  const [notesDrawerOpen, setNotesDrawerOpen] = useState(false);
  const [notesTagFilter, setNotesTagFilter] = useState("ALL");
  const [manifestExpanded, setManifestExpanded] = useState(true);
  const [visibleLimit, setVisibleLimit] = useState(PAGE_SIZE);

  // Watchlist / Whitelist Manager drawer state
  const [listsDrawerOpen, setListsDrawerOpen] = useState(false);
  const [activeListTab, setActiveListTab] = useState("watchlist");
  const [newRuleDraft, setNewRuleDraft] = useState("");
  const [importDraft, setImportDraft] = useState("");
  const [listsNotice, setListsNotice] = useState(null);
  const [copiedListsJson, setCopiedListsJson] = useState(false);

  // Collapsible Global Search file group state
  const [collapsedSearchFiles, setCollapsedSearchFiles] = useState(
    () => new Set()
  );
  const [expandedHitFiles, setExpandedHitFiles] = useState(() => new Set());

  const globalSearchInputRef = useRef(null);
  const listsFileInputRef = useRef(null);
  const searchDebounceRef = useRef(null);

  const meta = report?.metadata ?? null;
  const flows = report?.flows ?? [];
  const flowChains = report?.flowChains ?? [];
  const findings = report?.findings ?? [];
  const urls = report?.urls ?? [];
  const cssUrls = report?.cssUrls ?? [];
  const dnrSummary = meta?.dnrSummary ?? null;
  const manifestEntrypoints = meta?.manifestEntrypoints ?? [];
  const permissionUsage = meta?.permissionUsage ?? {};
  const omittedWildcardFlows = report?.stats?.omittedWildcardFlows ?? 0;

  useEffect(() => {
    return () => {
      if (searchDebounceRef.current !== null) {
        clearTimeout(searchDebounceRef.current);
      }
    };
  }, []);

  useEffect(() => {
    setCollapsedSearchFiles(new Set());
    setExpandedHitFiles(new Set());
  }, [globalSearchResults]);

  useEffect(() => {
    setVisibleLimit(PAGE_SIZE);
  }, [
    report,
    rightTab,
    riskFilter,
    flowsThisFileOnly,
    findingSevFilter,
    urlFilter,
    urlCategoryFilter,
    hideSafeUrls,
  ]);

  useEffect(() => {
    if (flowsThisFileOnly) {
      setVisibleLimit(PAGE_SIZE);
    }
  }, [activePath, flowsThisFileOnly]);

  useEffect(() => {
    const onFocusGlobalSearch = () => {
      requestAnimationFrame(() => {
        if (globalSearchInputRef.current) {
          globalSearchInputRef.current.focus();
          globalSearchInputRef.current.select();
        }
      });
    };
    const onCloseOverlays = () => {
      setEntrypointsOpen(false);
      setListsDrawerOpen(false);
      setNotesDrawerOpen(false);
    };

    window.addEventListener("crx-wb:focus-global-search", onFocusGlobalSearch);
    window.addEventListener("crx-wb:close-overlays", onCloseOverlays);
    return () => {
      window.removeEventListener(
        "crx-wb:focus-global-search",
        onFocusGlobalSearch
      );
      window.removeEventListener("crx-wb:close-overlays", onCloseOverlays);
    };
  }, []);

  const flowsForActiveFileCount = useMemo(() => {
    if (!activePath) return 0;
    let count = 0;
    for (const f of flows) {
      if (f.sender.file === activePath || f.receiver.file === activePath) {
        count += 1;
      }
    }
    for (const c of flowChains) {
      if (
        c.hop1.sender.file === activePath ||
        c.hop1.receiver.file === activePath ||
        c.hop2.receiver.file === activePath
      ) {
        count += 1;
      }
    }
    return count;
  }, [flows, flowChains, activePath]);

  const filteredChains = useMemo(() => {
    return flowChains.filter((c) => {
      if (
        flowsThisFileOnly &&
        activePath &&
        c.hop1.sender.file !== activePath &&
        c.hop1.receiver.file !== activePath &&
        c.hop2.receiver.file !== activePath
      ) {
        return false;
      }
      if (riskFilter !== "ALL" && c.risk !== riskFilter) {
        return false;
      }
      return true;
    });
  }, [flowChains, flowsThisFileOnly, activePath, riskFilter]);

  const filteredFlows = useMemo(() => {
    return flows.filter((f) => {
      if (
        flowsThisFileOnly &&
        activePath &&
        f.sender.file !== activePath &&
        f.receiver.file !== activePath
      ) {
        return false;
      }
      if (riskFilter !== "ALL" && f.risk !== riskFilter) {
        return false;
      }
      return true;
    });
  }, [flows, flowsThisFileOnly, activePath, riskFilter]);

  const filteredFindings = useMemo(() => {
    if (findingSevFilter === "ALL") return findings;
    return findings.filter((f) => f.severity === findingSevFilter);
  }, [findings, findingSevFilter]);

  const classifiedAllUrls = useMemo(() => {
    const combined = [
      ...urls.map((u) => ({ ...u, source: "code" })),
      ...cssUrls.map((u) => ({ ...u, source: "css" })),
    ];
    return classifyUrls(combined, {
      watchlist: urlWatchlist,
      whitelist: urlWhitelist,
    });
  }, [urls, cssUrls, urlWatchlist, urlWhitelist]);

  const urlCategoryCounts = useMemo(() => {
    const counts = {
      all: classifiedAllUrls.length,
      threat: 0,
      flagged: 0,
      script: 0,
      http: 0,
      other: 0,
      safe: 0,
    };
    for (const item of classifiedAllUrls) {
      const cat = item.classification.category;
      if (counts[cat] !== undefined) counts[cat] += 1;
    }
    return counts;
  }, [classifiedAllUrls]);

  const visibleClassifiedUrls = useMemo(() => {
    const q = urlFilter.trim().toLowerCase();
    return classifiedAllUrls.filter((item) => {
      const cat = item.classification.category;

      if (urlCategoryFilter !== "all") {
        if (cat !== urlCategoryFilter) return false;
      } else if (hideSafeUrls && cat === "safe") {
        return false;
      }

      if (q) {
        const matchesQuery =
          item.url.toLowerCase().includes(q) ||
          item.file.toLowerCase().includes(q) ||
          item.classification.label.toLowerCase().includes(q);
        if (!matchesQuery) return false;
      }

      return true;
    });
  }, [classifiedAllUrls, urlCategoryFilter, hideSafeUrls, urlFilter]);

  const paginatedFlows = useMemo(
    () => filteredFlows.slice(0, visibleLimit),
    [filteredFlows, visibleLimit]
  );

  const paginatedFindings = useMemo(
    () => filteredFindings.slice(0, visibleLimit),
    [filteredFindings, visibleLimit]
  );

  const paginatedUrls = useMemo(
    () => visibleClassifiedUrls.slice(0, visibleLimit),
    [visibleClassifiedUrls, visibleLimit]
  );

  const urlCardIndexes = useMemo(
    () => new Map(visibleClassifiedUrls.map((item, index) => [item, index])),
    [visibleClassifiedUrls]
  );

  const entrypointStats = useMemo(() => {
    let missing = 0;
    let skipped = 0;
    for (const ep of manifestEntrypoints) {
      if (ep.status === "MISSING") missing += 1;
      else if (ep.status === "SKIPPED") skipped += 1;
    }
    return { total: manifestEntrypoints.length, missing, skipped };
  }, [manifestEntrypoints]);

  const filteredBookmarks = useMemo(() => {
    if (notesTagFilter === "ALL") return activeBookmarks;
    return activeBookmarks.filter((bm) => bm.tag === notesTagFilter);
  }, [activeBookmarks, notesTagFilter]);

  const permissions = meta?.permissions ?? [];
  const optionalPermissions = meta?.optionalPermissions ?? [];
  const hostPermissions = meta?.hostPermissions ?? [];
  const totalUrlCount = classifiedAllUrls.length;
  const threatUrlCount = urlCategoryCounts.threat;

  const manifestPillCount =
    permissions.length +
    optionalPermissions.length +
    hostPermissions.length +
    (meta?.externallyConnectable ? 1 : 0) +
    (dnrSummary && dnrSummary.totalRulesets > 0 ? 1 : 0);

  const manifestSummaryText = useMemo(() => {
    const parts = [];
    const totalPerms = permissions.length + optionalPermissions.length;
    if (totalPerms > 0) {
      parts.push(`${totalPerms} ${totalPerms === 1 ? "perm" : "perms"}`);
    }
    if (hostPermissions.length > 0) {
      parts.push(
        `${hostPermissions.length} ${hostPermissions.length === 1 ? "host" : "hosts"}`
      );
    }
    if (meta?.externallyConnectable) {
      parts.push("ext_conn");
    }
    if (dnrSummary && dnrSummary.totalRulesets > 0) {
      parts.push(`DNR ${dnrSummary.totalRulesets}`);
    }
    return parts.length > 0 ? parts.join(" · ") : "No declared permissions";
  }, [
    permissions.length,
    optionalPermissions.length,
    hostPermissions.length,
    meta?.externallyConnectable,
    dnrSummary,
  ]);

  useEffect(() => {
    setManifestExpanded(manifestPillCount <= 8);
  }, [report?.metadata?.sha256]);

  const dnrHasCritical = Boolean(
    dnrSummary && dnrSummary.securityHeaderStrips > 0
  );
  const dnrHasHigh = Boolean(
    dnrSummary && (dnrSummary.authHeaderTampers > 0 || dnrSummary.redirects > 0)
  );

  const handleDnrSummaryClick = () => {
    const firstRuleset =
      dnrSummary?.rulesets?.find((r) => r.status === "parsed")?.path ||
      meta?.dnrRulePaths?.[0];
    if (firstRuleset) {
      jumpToLocation(firstRuleset, 1);
    } else {
      setRightTab("findings");
    }
  };

  const handleCopyUrl = async (url, key) => {
    const ok = await copyTextSafe(url);
    if (ok) {
      setCopiedUrlKey(key);
      setTimeout(() => {
        setCopiedUrlKey((prev) => (prev === key ? null : prev));
      }, 1400);
    }
  };

  const showTempListsNotice = (msg) => {
    setListsNotice(msg);
    setTimeout(() => {
      setListsNotice((prev) => (prev === msg ? null : prev));
    }, 3000);
  };

  const handleAddSingleRule = (e) => {
    e.preventDefault();
    const raw = newRuleDraft.trim();
    if (!raw) return;
    const ok =
      activeListTab === "watchlist"
        ? addWatchlistRule(raw)
        : addWhitelistRule(raw);
    if (ok) {
      setNewRuleDraft("");
    }
  };

  const handleImportListsText = (mode) => {
    const raw = importDraft.trim();
    if (!raw) return;
    const summary = importDomainLists(raw, mode, activeListTab);
    setImportDraft("");
    showTempListsNotice(
      `${mode === "replace" ? "Replaced" : "Merged"} (${summary.watchlistCount} watch / ${summary.whitelistCount} white)`
    );
  };

  const handleImportListsFile = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      setImportDraft(text);
      showTempListsNotice(
        `Loaded "${file.name}" — choose Merge or Replace below.`
      );
    } catch {
      showTempListsNotice("Failed to read selected file.");
    }
  };

  const handleCopyListsJson = async () => {
    const payload = JSON.stringify(
      { watchlist: urlWatchlist, whitelist: urlWhitelist },
      null,
      2
    );
    const ok = await copyTextSafe(payload);
    if (ok) {
      setCopiedListsJson(true);
      setTimeout(() => setCopiedListsJson(false), 1500);
    }
  };

  const handleExportListsJson = () => {
    triggerJsonDownload(
      { watchlist: urlWatchlist, whitelist: urlWhitelist },
      "charlotte-url-lists.json"
    );
  };

  const handleGlobalSearchInputChange = (e) => {
    const nextValue = e.target.value;
    setGlobalSearchQuery(nextValue);

    if (searchDebounceRef.current !== null) {
      clearTimeout(searchDebounceRef.current);
      searchDebounceRef.current = null;
    }

    if (nextValue.length === 0) {
      clearGlobalSearch();
      return;
    }

    searchDebounceRef.current = setTimeout(() => {
      searchDebounceRef.current = null;
      runGlobalSearch(nextValue);
    }, 220);
  };

  const handleGlobalSearchSubmit = (e) => {
    e.preventDefault();
    if (searchDebounceRef.current !== null) {
      clearTimeout(searchDebounceRef.current);
      searchDebounceRef.current = null;
    }
    runGlobalSearch();
  };

  const handleToggleSearchOption = (patch) => {
    setGlobalSearchOptions(patch);
    if (globalSearchQuery.length > 0) {
      if (searchDebounceRef.current !== null) {
        clearTimeout(searchDebounceRef.current);
        searchDebounceRef.current = null;
      }
      runGlobalSearch();
    }
  };

  const searchGroups = globalSearchResults?.groups ?? [];
  const allSearchGroupsCollapsed =
    searchGroups.length > 0 && collapsedSearchFiles.size >= searchGroups.length;

  const toggleCollapseAllSearch = () => {
    if (allSearchGroupsCollapsed) {
      setCollapsedSearchFiles(new Set());
    } else {
      setCollapsedSearchFiles(new Set(searchGroups.map((g) => g.file)));
    }
  };

  const toggleSingleSearchGroup = (filePath) => {
    setCollapsedSearchFiles((prev) => {
      const next = new Set(prev);
      if (next.has(filePath)) next.delete(filePath);
      else next.add(filePath);
      return next;
    });
  };

  const expandAllHitsInFile = (filePath) => {
    setExpandedHitFiles((prev) => {
      const next = new Set(prev);
      next.add(filePath);
      return next;
    });
  };

  const renderPermissionPill = (perm, isOptional) => {
    const usage = permissionUsage[perm] ?? null;
    const isSensitive = SENSITIVE_PERMS.has(perm);
    const isImplicit = Boolean(usage?.isImplicit);
    const count = usage?.count ?? null;
    const isUnused = !isImplicit && count === 0;

    let tooltip = isOptional
      ? `Optional permission: ${perm}`
      : `Permission: ${perm}`;
    if (usage) {
      if (isImplicit) {
        tooltip = `${perm} (implicit) — ${usage.implicitReason || "Behavioral permission"}. Click to search related APIs.`;
      } else if (usage.dnrStaticRules > 0) {
        tooltip = `${perm}: ${usage.jsCount} core JS hit(s) + ${usage.dnrStaticRules} static DNR rule(s). Click to search core JS usages.`;
      } else {
        tooltip = `${perm}: ${usage.jsCount} hit(s) across ${usage.fileCount} core JS file(s). Click to audit usages.`;
      }
    }

    const pillClasses = isUnused
      ? "wb-badge-medium hover:opacity-85"
      : isSensitive
        ? "wb-badge-high hover:opacity-85"
        : "wb-badge-neutral hover:border-wb-accent";

    return (
      <button
        key={`${isOptional ? "opt" : "req"}-${perm}`}
        type="button"
        onClick={() => auditPermission(perm, "core")}
        title={tooltip}
        className={`inline-flex items-center gap-1 rounded px-1.5 py-px font-mono text-[10px] font-semibold transition ${pillClasses}`}
      >
        <span>{perm}</span>
        {isOptional && (
          <span className="text-[8px] font-normal opacity-75">opt</span>
        )}
        {usage &&
          (isImplicit ? (
            <span className="text-[9px] font-normal opacity-70">implicit</span>
          ) : (
            <span className={isUnused ? "text-[9px] font-bold" : "text-[9px] opacity-80"}>
              · {count}
            </span>
          ))}
      </button>
    );
  };

  const activeListItems =
    activeListTab === "watchlist" ? urlWatchlist : urlWhitelist;

  return (
    <aside className="flex min-h-0 min-w-0 w-full flex-1 flex-col bg-wb-panel text-wb-text">
      {/* Compact Collapsible Manifest Surface + Clickable Permission Pills + DNR + Entrypoints */}
      {meta && (
        <div className="shrink-0 border-b border-wb-border bg-wb-chrome px-2.5 py-1.5">
          <div className="flex min-w-0 flex-wrap items-center justify-between gap-1.5">
            <button
              type="button"
              onClick={() => setManifestExpanded((prev) => !prev)}
              title={
                manifestExpanded
                  ? "Collapse Manifest Surface pills"
                  : "Expand Manifest Surface permissions & hosts"
              }
              className="inline-flex min-w-0 items-center gap-1 rounded px-0.5 py-0.5 text-[10px] font-bold tracking-wider text-wb-text-secondary uppercase transition-colors hover:text-wb-text"
            >
              {manifestExpanded ? (
                <ChevronDown className="h-3 w-3 shrink-0" />
              ) : (
                <ChevronRight className="h-3 w-3 shrink-0" />
              )}
              <Lock className="h-3 w-3 shrink-0 text-wb-accent-text" />
              <span className="truncate">Manifest</span>
            </button>

            <div className="flex shrink-0 items-center gap-1.5">
              <button
                type="button"
                onClick={() => setNotesDrawerOpen((prev) => !prev)}
                className={`inline-flex items-center gap-1 rounded px-1.5 py-px font-mono text-[10px] font-semibold transition ${
                  notesDrawerOpen || activeBookmarks.length > 0
                    ? "wb-badge-purple hover:opacity-85"
                    : "wb-badge-neutral hover:opacity-85"
                }`}
                title="Toggle Analyst Review Bookmarks & Notes drawer (shortcut: m in editor)"
              >
                <Bookmark className="h-2.5 w-2.5" />
                <span>Notes ({activeBookmarks.length})</span>
                {notesDrawerOpen ? (
                  <ChevronUp className="h-3 w-3" />
                ) : (
                  <ChevronDown className="h-3 w-3" />
                )}
              </button>

              {entrypointStats.total > 0 && (
                <button
                  type="button"
                  onClick={() => setEntrypointsOpen((prev) => !prev)}
                  className={`inline-flex items-center gap-1 rounded px-1.5 py-px font-mono text-[10px] font-semibold transition ${
                    entrypointStats.missing > 0
                      ? "wb-badge-critical hover:opacity-85"
                      : entrypointStats.skipped > 0
                        ? "wb-badge-medium hover:opacity-85"
                        : "wb-badge-neutral hover:opacity-85"
                  }`}
                  title="Inspect manifest-referenced entrypoints cross-check"
                >
                  <ListChecks className="h-3 w-3" />
                  <span>
                    Entry ({entrypointStats.total}
                    {entrypointStats.missing > 0
                      ? ` · ${entrypointStats.missing}!`
                      : ""}
                    )
                  </span>
                  {entrypointsOpen ? (
                    <ChevronUp className="h-3 w-3" />
                  ) : (
                    <ChevronDown className="h-3 w-3" />
                  )}
                </button>
              )}

              <button
                type="button"
                onClick={() => jumpToLocation("manifest.json", 1)}
                className="font-mono text-[10px] text-wb-accent-text hover:underline"
              >
                manifest.json
              </button>
            </div>
          </div>

          {!manifestExpanded ? (
            <button
              type="button"
              onClick={() => setManifestExpanded(true)}
              className="mt-1 flex w-full items-center justify-between gap-2 rounded border border-wb-border-subtle bg-wb-panel px-2 py-0.5 text-left font-mono text-[10px] text-wb-text-secondary transition-colors hover:border-wb-accent hover:text-wb-text"
              title="Click to expand all permissions, hosts, and DNR rulesets"
            >
              <span className="truncate">{manifestSummaryText}</span>
              <span className="shrink-0 text-[9px] text-wb-accent-text">
                Expand
              </span>
            </button>
          ) : (
            <div className="mt-1.5 flex max-h-20 flex-wrap gap-1 overflow-y-auto">
            {permissions.length === 0 &&
              optionalPermissions.length === 0 &&
              hostPermissions.length === 0 &&
              (!dnrSummary || dnrSummary.totalRulesets === 0) && (
                <span className="font-mono text-[10px] text-wb-text-muted">
                  No declared permissions
                </span>
              )}

            {permissions.map((perm) => renderPermissionPill(perm, false))}
            {optionalPermissions.map((perm) => renderPermissionPill(perm, true))}

            {hostPermissions.map((host) => {
              const isBroad =
                host === "<all_urls>" ||
                host === "*://*/*" ||
                host === "http://*/*" ||
                host === "https://*/*";
              return (
                <span
                  key={`host-${host}`}
                  className={
                    isBroad
                      ? "wb-badge-critical rounded px-1.5 py-px font-mono text-[10px] font-semibold"
                      : "wb-badge-info rounded px-1.5 py-px font-mono text-[10px]"
                  }
                >
                  {host}
                </span>
              );
            })}

            {meta.externallyConnectable && (
              <span className="wb-badge-purple rounded px-1.5 py-px font-mono text-[10px] font-semibold">
                externally_connectable
              </span>
            )}

            {dnrSummary && dnrSummary.totalRulesets > 0 && (
              <button
                type="button"
                onClick={handleDnrSummaryClick}
                title={`MV3 DNR Static Rulesets — Security header strips: ${dnrSummary.securityHeaderStrips}, Auth/cookie tampers: ${dnrSummary.authHeaderTampers}, Redirects: ${dnrSummary.redirects}, Regex rules: ${dnrSummary.regexRules}`}
                className={
                  dnrHasCritical
                    ? "wb-badge-critical rounded px-1.5 py-px font-mono text-[10px] font-bold hover:opacity-85"
                    : dnrHasHigh
                      ? "wb-badge-medium rounded px-1.5 py-px font-mono text-[10px] font-bold hover:opacity-85"
                      : "wb-badge-info rounded px-1.5 py-px font-mono text-[10px] font-semibold hover:opacity-85"
                }
              >
                DNR: {dnrSummary.totalRulesets}{" "}
                {dnrSummary.totalRulesets === 1 ? "ruleset" : "rulesets"} /{" "}
                {dnrSummary.totalRules} rules
              </button>
            )}
            </div>
          )}

          {/* Collapsible Manifest Entrypoints Cross-Check */}
          {entrypointsOpen && manifestEntrypoints.length > 0 && (
            <div className="mt-1.5 max-h-32 overflow-auto rounded border border-wb-border bg-wb-base p-1">
              {manifestEntrypoints.map((ep) => (
                <button
                  key={`${ep.role}:${ep.path}`}
                  type="button"
                  onClick={() => {
                    if (ep.exists) {
                      jumpToLocation(ep.path, 1);
                    } else {
                      jumpToLocation("manifest.json", ep.manifestLine || 1);
                    }
                  }}
                  title={
                    ep.exists
                      ? `Open ${ep.path} (${ep.role})`
                      : `Missing file — jump to manifest.json:${ep.manifestLine}`
                  }
                  className="mb-0.5 flex w-full items-center gap-1.5 rounded px-1.5 py-0.5 text-left font-mono text-[10px] text-wb-text last:mb-0 hover:bg-wb-surface"
                >
                  <span
                    className={`shrink-0 rounded px-1 py-px text-[9px] font-bold ${
                      ENTRYPOINT_STATUS_STYLE[ep.status] ||
                      ENTRYPOINT_STATUS_STYLE.SKIPPED
                    }`}
                  >
                    {ep.status}
                  </span>
                  <span className="min-w-0 flex-1 truncate">{ep.path}</span>
                  <span className="shrink-0 text-[9px] text-wb-text-muted">
                    {ep.role}
                  </span>
                </button>
              ))}
            </div>
          )}

          {/* Collapsible Analyst Review Bookmarks & Notes Drawer */}
          {notesDrawerOpen && (
            <div className="mt-1.5 rounded border border-wb-border bg-wb-base p-2 text-xs">
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-1">
                <div className="flex flex-wrap gap-1">
                  {[
                    ["ALL", "All"],
                    ["suspicious", "suspicious"],
                    ["todo", "todo"],
                    ["benign", "benign"],
                  ].map(([tagId, label]) => (
                    <button
                      key={tagId}
                      type="button"
                      onClick={() => setNotesTagFilter(tagId)}
                      className={`rounded px-1.5 py-px font-mono text-[10px] font-semibold transition ${
                        notesTagFilter === tagId
                          ? "bg-wb-accent text-white"
                          : "border border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <span className="font-mono text-[9px] text-wb-text-muted">
                  Press <kbd className="rounded border border-wb-border px-1">m</kbd> in code
                </span>
              </div>

              <div className="max-h-48 overflow-y-auto">
                {filteredBookmarks.length === 0 ? (
                  <div className="py-3 text-center font-mono text-[10px] text-wb-text-muted">
                    {activeBookmarks.length === 0
                      ? "No review notes saved for this extension yet."
                      : `No notes tagged "${notesTagFilter}".`}
                  </div>
                ) : (
                  <div className="flex flex-col gap-1.5">
                    {filteredBookmarks.map((bm) => (
                      <div
                        key={bm.id}
                        className="rounded border border-wb-border-subtle bg-wb-panel p-1.5"
                      >
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`shrink-0 rounded px-1 py-px font-mono text-[9px] font-bold uppercase ${
                              BOOKMARK_TAG_BADGE[bm.tag] ||
                              BOOKMARK_TAG_BADGE.suspicious
                            }`}
                          >
                            {bm.tag}
                          </span>

                          <button
                            type="button"
                            onClick={() => jumpToLocation(bm.file, bm.line)}
                            title={`Jump to ${bm.file}:L${bm.line}`}
                            className="min-w-0 flex-1 truncate text-left font-mono text-[10px] font-semibold text-wb-accent-text hover:underline"
                          >
                            {bm.file}:L{bm.line}
                          </button>

                          <button
                            type="button"
                            onClick={() => removeBookmark(bm.id)}
                            title="Delete note"
                            aria-label={`Delete note at ${bm.file}:${bm.line}`}
                            className="shrink-0 rounded p-0.5 text-wb-text-muted transition-colors hover:bg-wb-surface hover:text-wb-danger-text"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </div>

                        {bm.snippet && (
                          <div className="mt-1 truncate rounded bg-wb-base px-1.5 py-0.5 font-mono text-[10px] text-wb-text-muted">
                            {bm.snippet}
                          </div>
                        )}

                        {bm.note && (
                          <p className="mt-1 text-[11px] leading-snug whitespace-pre-wrap break-words text-wb-text-secondary">
                            {bm.note}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5 border-t border-wb-border-subtle pt-1.5 font-mono text-[10px]">
                <button
                  type="button"
                  disabled={activeBookmarks.length === 0}
                  onClick={clearCurrentPackageBookmarks}
                  className="inline-flex items-center gap-1 rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 text-wb-danger-text transition-colors hover:bg-wb-elevated disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <Trash2 className="h-2.5 w-2.5" />
                  <span>Clear Package Notes</span>
                </button>

                <button
                  type="button"
                  disabled={savedBookmarkPackageCount === 0}
                  onClick={clearAllSavedBookmarks}
                  title="Quota relief: clear saved review notes across all stored packages"
                  className="text-[10px] text-wb-text-muted transition-colors hover:text-wb-danger-text hover:underline disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Clear All Saved ({savedBookmarkPackageCount}{" "}
                  {savedBookmarkPackageCount === 1 ? "pkg" : "pkgs"})
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 4 Inspector Tabs */}
      <div className="grid min-w-0 shrink-0 grid-cols-4 border-b border-wb-border bg-wb-chrome/70">
        <button
          type="button"
          onClick={() => setRightTab("flows")}
          title={`Cross-Context Flows (${flows.length})`}
          className={`flex min-w-0 items-center justify-center gap-0.5 border-b-2 px-0.5 py-1.5 text-[10px] font-bold tracking-tight uppercase transition ${
            rightTab === "flows"
              ? "border-wb-accent bg-wb-accent-soft text-wb-accent-text"
              : "border-transparent text-wb-text-secondary hover:text-wb-text"
          }`}
        >
          <Shield className="h-2.5 w-2.5 shrink-0" />
          <span className="truncate">Flows({flows.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("findings")}
          title={`Static Security Findings (${findings.length})`}
          className={`flex min-w-0 items-center justify-center gap-0.5 border-b-2 px-0.5 py-1.5 text-[10px] font-bold tracking-tight uppercase transition ${
            rightTab === "findings"
              ? "border-wb-accent bg-wb-accent-soft text-wb-accent-text"
              : "border-transparent text-wb-text-secondary hover:text-wb-text"
          }`}
        >
          <TriangleAlert className="h-2.5 w-2.5 shrink-0" />
          <span className="truncate">Finds({findings.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("urls")}
          title={`Extracted URLs (${totalUrlCount})`}
          className={`flex min-w-0 items-center justify-center gap-0.5 border-b-2 px-0.5 py-1.5 text-[10px] font-bold tracking-tight uppercase transition ${
            rightTab === "urls"
              ? "border-wb-accent bg-wb-accent-soft text-wb-accent-text"
              : "border-transparent text-wb-text-secondary hover:text-wb-text"
          }`}
        >
          <Globe
            className={`h-2.5 w-2.5 shrink-0 ${threatUrlCount > 0 ? "text-wb-danger-text" : ""}`}
          />
          <span className="truncate">URLs({totalUrlCount})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("search")}
          title="Global Package Search (Ctrl+Shift+F)"
          className={`flex min-w-0 items-center justify-center gap-0.5 border-b-2 px-0.5 py-1.5 text-[10px] font-bold tracking-tight uppercase transition ${
            rightTab === "search"
              ? "border-wb-accent bg-wb-accent-soft text-wb-accent-text"
              : "border-transparent text-wb-text-secondary hover:text-wb-text"
          }`}
        >
          <Search className="h-2.5 w-2.5 shrink-0" />
          <span className="truncate">
            Search
            {globalSearchResults
              ? `(${globalSearchResults.totalMatches}${globalSearchResults.hasCappedFileCounts ? "+" : ""})`
              : ""}
          </span>
        </button>
      </div>

      {/* Tab Body (Lazygit / cgit compact density) */}
      <div className="min-h-0 flex-1 overflow-auto p-2">
        {rightTab === "flows" && (
          <div>
            {(flows.length > 0 || flowChains.length > 0) && (
              <div className="mb-2 flex flex-wrap items-center justify-between gap-1.5">
                <div className="flex flex-wrap gap-1">
                  {["ALL", "CRITICAL", "HIGH", "MEDIUM", "INFO"].map((lvl) => (
                    <button
                      key={lvl}
                      type="button"
                      onClick={() => setRiskFilter(lvl)}
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                        riskFilter === lvl
                          ? "bg-wb-accent text-white"
                          : "border border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                      }`}
                    >
                      {lvl}
                    </button>
                  ))}
                </div>

                <button
                  type="button"
                  disabled={!activePath}
                  onClick={toggleFlowsThisFileOnly}
                  title="Show only cross-context flows and chains involving the active file"
                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold transition disabled:cursor-not-allowed disabled:opacity-40 ${
                    flowsThisFileOnly
                      ? "wb-badge-info"
                      : "border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                  }`}
                >
                  <Filter className="h-2.5 w-2.5" />
                  <span>This File ({flowsForActiveFileCount})</span>
                </button>
              </div>
            )}

            {filteredChains.length > 0 && (
              <section className="mb-2.5">
                <div className="mb-1 flex items-center justify-between font-mono text-[10px] font-bold tracking-wider text-wb-danger-text uppercase">
                  <span>Multi-Hop Chains ({filteredChains.length})</span>
                  <span className="text-[9px] font-normal text-wb-text-muted">
                    Escalating 2-hop relays
                  </span>
                </div>

                {filteredChains.map((chain) => (
                  <article
                    key={chain.id}
                    className={`mb-1.5 rounded-md border border-wb-border border-l-4 bg-wb-elevated p-2 ${
                      RISK_CARD_BORDER[chain.risk] || "border-l-orange-500"
                    }`}
                  >
                    <div className="mb-1 flex flex-wrap items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-px font-mono text-[10px] font-extrabold ${
                          RISK_PILL[chain.risk] || RISK_PILL.HIGH
                        }`}
                      >
                        {chain.risk}
                      </span>
                      <span className="wb-badge-purple rounded px-1.5 py-px font-mono text-[9px] font-bold">
                        2-HOP
                      </span>
                      <span className="font-mono text-[11px] font-semibold text-wb-text">
                        {chain.route}
                      </span>
                    </div>

                    <p className="text-[11px] leading-snug text-wb-text-secondary">
                      {chain.reason}
                    </p>

                    <div className="mt-1 font-mono text-[10px] text-wb-accent-text">
                      {chain.hop1.channel} [{chain.hop1.key}] &rarr;{" "}
                      {chain.hop2.channel} [{chain.hop2.key}]
                    </div>

                    <HopButton
                      roleLabel="ORIGIN"
                      endpoint={chain.hop1.sender}
                      onJump={jumpToLocation}
                    />

                    <div className="mt-1 flex w-full items-center gap-1.5 rounded border border-wb-border-subtle bg-wb-base px-2 py-1 font-mono text-[11px] text-wb-text">
                      <span className="w-11 shrink-0 text-[9px] font-bold tracking-wide text-amber-500">
                        RELAY
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          jumpToLocation(
                            chain.hop1.receiver.file,
                            chain.hop1.receiver.line
                          )
                        }
                        title={`Jump to relay receiver ${chain.hop1.receiver.file}:${chain.hop1.receiver.line} (${chain.hop1.receiver.api})`}
                        className="min-w-0 flex-1 truncate text-left transition hover:text-wb-accent-text hover:underline"
                      >
                        {chain.hop1.receiver.file}:{chain.hop1.receiver.line}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          jumpToLocation(
                            chain.hop2.sender.file,
                            chain.hop2.sender.line
                          )
                        }
                        title={`Jump to relay forwarder ${chain.hop2.sender.file}:${chain.hop2.sender.line} (${chain.hop2.sender.api})`}
                        className="shrink-0 rounded border border-wb-border bg-wb-surface px-1.5 py-px text-[10px] text-wb-accent-text transition hover:border-wb-accent hover:bg-wb-accent-soft"
                      >
                        &rarr; L{chain.hop2.sender.line}
                      </button>
                      <span
                        title={getContextTooltip(chain.hop1.receiver.context)}
                        className={`shrink-0 rounded px-1 py-px text-[9px] font-bold ${
                          CTX_PILL[chain.hop1.receiver.context] ||
                          CTX_PILL.UNKNOWN
                        }`}
                      >
                        {chain.hop1.receiver.context}
                      </span>
                    </div>

                    <HopButton
                      roleLabel="TARGET"
                      endpoint={chain.hop2.receiver}
                      onJump={jumpToLocation}
                    />

                    {(chain.targetSinks?.length ?? 0) > 0 && (
                      <div className="mt-1.5 font-mono text-[10px] text-amber-500">
                        Target Sinks: {chain.targetSinks.join(", ")}
                      </div>
                    )}
                  </article>
                ))}
              </section>
            )}

            {filteredFlows.length === 0 && filteredChains.length === 0 ? (
              <div className="rounded-md border border-wb-border bg-wb-base p-4 text-center text-xs text-wb-text-muted">
                {flows.length === 0 && flowChains.length === 0
                  ? "No cross-context flows linked across extension files."
                  : flowsThisFileOnly
                    ? `No flows match "${riskFilter}" for ${activePath}.`
                    : `No flows with risk "${riskFilter}".`}
              </div>
            ) : filteredFlows.length > 0 ? (
              <>
                {paginatedFlows.map((flow) => (
                  <article
                    key={flow.id}
                    className={`mb-1.5 rounded-md border border-wb-border border-l-4 bg-wb-elevated p-2 ${
                      RISK_CARD_BORDER[flow.risk] || "border-l-wb-border"
                    }`}
                  >
                    <div className="mb-1 flex flex-wrap items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-px font-mono text-[10px] font-extrabold ${
                          RISK_PILL[flow.risk] || RISK_PILL.INFO
                        }`}
                      >
                        {flow.risk}
                      </span>
                      <span className="font-mono text-[11px] font-semibold text-wb-text">
                        {flow.channel}
                      </span>
                      <span className="wb-badge-info rounded px-1.5 py-px font-mono text-[10px]">
                        key=&ldquo;{flow.key}&rdquo;
                      </span>
                      {(flow.occurrences ?? 1) > 1 && (
                        <span
                          title={`Deduplicated across ${flow.occurrences} call sites between these files`}
                          className="wb-badge-neutral rounded px-1.5 py-px font-mono text-[10px] font-semibold"
                        >
                          &times;{flow.occurrences}
                        </span>
                      )}
                    </div>

                    <p className="text-[11px] leading-snug text-wb-text-secondary">
                      {flow.reason}
                    </p>

                    <HopButton
                      roleLabel="FROM"
                      endpoint={flow.sender}
                      onJump={jumpToLocation}
                    />
                    <HopButton
                      roleLabel="TO"
                      endpoint={flow.receiver}
                      onJump={jumpToLocation}
                    />

                    {(flow.receiver.nearbySinks?.length ?? 0) > 0 && (
                      <div className="mt-1.5 font-mono text-[10px] text-amber-500">
                        Nearby Sinks: {flow.receiver.nearbySinks.join(", ")}
                      </div>
                    )}
                  </article>
                ))}

                {filteredFlows.length > visibleLimit && (
                  <button
                    type="button"
                    onClick={() => setVisibleLimit((prev) => prev + PAGE_SIZE)}
                    className="mt-1 mb-2 w-full rounded-md border border-wb-border bg-wb-surface px-3 py-1.5 font-mono text-[11px] font-semibold text-wb-accent-text transition hover:border-wb-accent hover:bg-wb-elevated"
                  >
                    Show{" "}
                    {Math.min(PAGE_SIZE, filteredFlows.length - visibleLimit)}{" "}
                    more ({filteredFlows.length - visibleLimit} remaining)
                  </button>
                )}
              </>
            ) : null}

            {omittedWildcardFlows > 0 && (
              <div className="mt-2 rounded-md border border-wb-border-subtle bg-wb-base px-2.5 py-1.5 font-mono text-[10px] leading-snug text-wb-text-muted">
                Capped wildcard INFO flows at 60 ({omittedWildcardFlows}{" "}
                additional wildcard INFO edges omitted; all CRITICAL/HIGH/MEDIUM
                and keyed flows are shown).
              </div>
            )}
          </div>
        )}

        {rightTab === "findings" && (
          <div>
            {findings.length > 0 && (
              <div className="mb-2 flex flex-wrap gap-1">
                {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setFindingSevFilter(sev)}
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                      findingSevFilter === sev
                        ? "bg-wb-accent text-white"
                        : "border border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            )}

            {filteredFindings.length === 0 ? (
              <div className="rounded-md border border-wb-border bg-wb-base p-4 text-center text-xs text-wb-text-muted">
                {findings.length === 0
                  ? "No static security or policy findings triggered."
                  : `No findings with severity "${findingSevFilter}".`}
              </div>
            ) : (
              <>
                {paginatedFindings.map((item) => (
                  <article
                    key={item.id}
                    className={`mb-1.5 rounded-md border border-wb-border border-l-4 bg-wb-elevated p-2 ${
                      RISK_CARD_BORDER[item.severity] || "border-l-wb-border"
                    }`}
                  >
                    <div className="mb-1 flex flex-wrap items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-px font-mono text-[10px] font-extrabold ${
                          RISK_PILL[item.severity] || RISK_PILL.LOW
                        }`}
                      >
                        {item.severity}
                      </span>
                      <span className="font-mono text-[11px] font-semibold break-all text-wb-text">
                        {item.ruleId}
                      </span>
                    </div>

                    <p className="mb-1.5 text-[11px] leading-snug text-wb-text-secondary">
                      {item.message}
                    </p>

                    <button
                      type="button"
                      onClick={() => jumpToLocation(item.file, item.line)}
                      className="flex w-full items-center gap-1.5 rounded border border-wb-border-subtle bg-wb-base px-2 py-1 text-left font-mono text-[11px] text-wb-text transition hover:border-wb-accent hover:bg-wb-accent-soft"
                    >
                      <span className="min-w-0 flex-1 truncate">
                        {item.file}:{item.line}
                      </span>
                      <span
                        title={getContextTooltip(item.context)}
                        className={`shrink-0 rounded px-1 py-px text-[9px] font-bold ${
                          CTX_PILL[item.context] || CTX_PILL.UNKNOWN
                        }`}
                      >
                        {item.context}
                      </span>
                    </button>
                  </article>
                ))}

                {filteredFindings.length > visibleLimit && (
                  <button
                    type="button"
                    onClick={() => setVisibleLimit((prev) => prev + PAGE_SIZE)}
                    className="mt-1 mb-2 w-full rounded-md border border-wb-border bg-wb-surface px-3 py-1.5 font-mono text-[11px] font-semibold text-wb-accent-text transition hover:border-wb-accent hover:bg-wb-elevated"
                  >
                    Show{" "}
                    {Math.min(
                      PAGE_SIZE,
                      filteredFindings.length - visibleLimit
                    )}{" "}
                    more ({filteredFindings.length - visibleLimit} remaining)
                  </button>
                )}
              </>
            )}
          </div>
        )}

        {rightTab === "urls" && (
          <div>
            {/* URL Filter Bar + Lists Manager Toggle */}
            <div className="mb-1.5 flex items-center gap-1.5">
              <div className="relative min-w-0 flex-1">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-wb-text-muted" />
                <input
                  type="text"
                  value={urlFilter}
                  onChange={(e) => setUrlFilter(e.target.value)}
                  placeholder="Filter URLs, hosts, or files..."
                  className="w-full rounded-md border border-wb-border bg-wb-base py-1 pr-7 pl-8 text-xs text-wb-text placeholder-wb-text-muted outline-none focus:border-wb-accent"
                />
                {urlFilter && (
                  <button
                    type="button"
                    onClick={() => setUrlFilter("")}
                    className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-wb-text-muted hover:text-wb-text"
                    title="Clear filter"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <button
                type="button"
                onClick={() => setListsDrawerOpen((prev) => !prev)}
                className={`inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-semibold transition ${
                  listsDrawerOpen
                    ? "wb-badge-info"
                    : "border-wb-border bg-wb-surface text-wb-text hover:bg-wb-elevated"
                }`}
                title="Manage offline Watchlist & Whitelist rules"
              >
                <SlidersHorizontal className="h-3 w-3" />
                <span>
                  Lists ({urlWatchlist.length + urlWhitelist.length})
                </span>
              </button>
            </div>

            {/* Category Filter Pills + Persisted Hide Safe Toggle */}
            <div className="mb-2 flex flex-wrap items-center justify-between gap-1.5">
              <div className="flex flex-wrap gap-1">
                {URL_CATEGORY_FILTERS.map((cat) => {
                  const count = urlCategoryCounts[cat.id] ?? 0;
                  const active = urlCategoryFilter === cat.id;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => setUrlCategoryFilter(cat.id)}
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                        active
                          ? "bg-wb-accent text-white"
                          : cat.id === "threat" && count > 0
                            ? "wb-badge-critical hover:opacity-85"
                            : "border border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                      }`}
                    >
                      {cat.label} {count}
                    </button>
                  );
                })}
              </div>

              <label
                className="flex cursor-pointer items-center gap-1 text-[10px] font-medium text-wb-text-secondary select-none hover:text-wb-text"
                title="Hide XML namespaces, localhost, boilerplate, and whitelisted URLs when viewing All"
              >
                <input
                  type="checkbox"
                  checked={hideSafeUrls}
                  onChange={toggleHideSafeUrls}
                  className="h-3 w-3 accent-wb-accent"
                />
                <span>Hide Safe</span>
              </label>
            </div>

            {/* Inline Watchlist / Whitelist Manager Drawer */}
            {listsDrawerOpen && (
              <div className="mb-2.5 rounded-md border border-wb-border bg-wb-chrome p-2.5 text-xs">
                <input
                  ref={listsFileInputRef}
                  type="file"
                  accept=".json,.txt"
                  className="hidden"
                  onChange={handleImportListsFile}
                />

                <div className="mb-2 flex items-center justify-between gap-2">
                  <div className="inline-flex overflow-hidden rounded border border-wb-border bg-wb-base font-mono text-[10px] font-semibold">
                    <button
                      type="button"
                      onClick={() => setActiveListTab("watchlist")}
                      className={`px-2 py-1 transition ${
                        activeListTab === "watchlist"
                          ? "bg-red-600 text-white"
                          : "text-wb-text-secondary hover:text-wb-text"
                      }`}
                    >
                      Watchlist ({urlWatchlist.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveListTab("whitelist")}
                      className={`border-l border-wb-border px-2 py-1 transition ${
                        activeListTab === "whitelist"
                          ? "bg-emerald-600 text-white"
                          : "text-wb-text-secondary hover:text-wb-text"
                      }`}
                    >
                      Whitelist ({urlWhitelist.length})
                    </button>
                  </div>

                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={handleCopyListsJson}
                      title="Copy both lists as JSON"
                      className="inline-flex items-center gap-1 rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 text-[10px] text-wb-text hover:bg-wb-elevated"
                    >
                      {copiedListsJson ? (
                        <Check className="h-3 w-3 text-emerald-500" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      <span>{copiedListsJson ? "Copied" : "Copy"}</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleExportListsJson}
                      title="Export charlotte-url-lists.json"
                      className="inline-flex items-center gap-1 rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 text-[10px] text-wb-text hover:bg-wb-elevated"
                    >
                      <Download className="h-3 w-3" />
                      <span>Export</span>
                    </button>
                    <button
                      type="button"
                      disabled={activeListItems.length === 0}
                      onClick={() => clearDomainList(activeListTab)}
                      title={`Clear all ${activeListTab} rules`}
                      className="inline-flex items-center gap-0.5 rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 text-[10px] text-wb-danger-text hover:bg-wb-elevated disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <Trash2 className="h-3 w-3" />
                      <span>Clear</span>
                    </button>
                  </div>
                </div>

                {/* Add Single Rule */}
                <form
                  onSubmit={handleAddSingleRule}
                  className="mb-2 flex gap-1.5"
                >
                  <input
                    type="text"
                    value={newRuleDraft}
                    onChange={(e) => setNewRuleDraft(e.target.value)}
                    placeholder={
                      activeListTab === "watchlist"
                        ? "Add domain, path, or keyword (e.g. evil.com)..."
                        : "Add trusted domain (e.g. googleapis.com)..."
                    }
                    className="min-w-0 flex-1 rounded border border-wb-border bg-wb-base px-2 py-1 font-mono text-[11px] text-wb-text placeholder-wb-text-muted outline-none focus:border-wb-accent"
                  />
                  <button
                    type="submit"
                    disabled={!newRuleDraft.trim()}
                    className="inline-flex shrink-0 items-center gap-1 rounded bg-wb-accent px-2 py-1 text-[11px] font-semibold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Plus className="h-3 w-3" />
                    <span>Add</span>
                  </button>
                </form>

                {/* Active Rule Chips */}
                <div className="mb-2 flex max-h-24 flex-wrap gap-1 overflow-y-auto rounded border border-wb-border-subtle bg-wb-base p-1.5">
                  {activeListItems.length === 0 ? (
                    <span className="font-mono text-[10px] text-wb-text-muted">
                      No {activeListTab} rules configured.
                    </span>
                  ) : (
                    activeListItems.map((rule) => (
                      <span
                        key={rule}
                        className={`inline-flex items-center gap-1 rounded px-1.5 py-px font-mono text-[10px] ${
                          activeListTab === "watchlist"
                            ? "wb-badge-critical"
                            : "wb-badge-success"
                        }`}
                      >
                        <span>{rule}</span>
                        <button
                          type="button"
                          onClick={() =>
                            activeListTab === "watchlist"
                              ? removeWatchlistRule(rule)
                              : removeWhitelistRule(rule)
                          }
                          className="rounded hover:opacity-75"
                          title={`Remove ${rule}`}
                        >
                          <X className="h-2.5 w-2.5" />
                        </button>
                      </span>
                    ))
                  )}
                </div>

                {/* Bulk Paste / File Import */}
                <div className="border-t border-wb-border-subtle pt-2">
                  <div className="mb-1 flex items-center justify-between">
                    <span className="text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                      Import JSON ({`{watchlist, whitelist}`}) or Plain Text
                    </span>
                    <button
                      type="button"
                      onClick={() => listsFileInputRef.current?.click()}
                      className="inline-flex items-center gap-1 text-[10px] text-wb-accent-text hover:underline"
                    >
                      <Upload className="h-3 w-3" />
                      <span>Load .json / .txt</span>
                    </button>
                  </div>

                  <textarea
                    rows={2}
                    value={importDraft}
                    onChange={(e) => setImportDraft(e.target.value)}
                    placeholder='{"watchlist":["bad.com"],"whitelist":["trusted.com"]} or newline/comma domains...'
                    className="w-full rounded border border-wb-border bg-wb-base p-1.5 font-mono text-[10px] text-wb-text placeholder-wb-text-muted outline-none focus:border-wb-accent"
                  />

                  <div className="mt-1.5 flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-[10px] text-wb-accent-text">
                      {listsNotice || ""}
                    </span>
                    <div className="flex shrink-0 gap-1.5">
                      <button
                        type="button"
                        disabled={!importDraft.trim()}
                        onClick={() => handleImportListsText("merge")}
                        className="wb-badge-info rounded px-2 py-0.5 text-[10px] font-semibold transition-opacity hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        Merge
                      </button>
                      <button
                        type="button"
                        disabled={!importDraft.trim()}
                        onClick={() => handleImportListsText("replace")}
                        className="wb-badge-medium rounded px-2 py-0.5 text-[10px] font-semibold transition-opacity hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        Replace
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* Classified URL Cards */}
            {visibleClassifiedUrls.length === 0 ? (
              <div className="rounded-md border border-wb-border bg-wb-base p-4 text-center text-xs text-wb-text-muted">
                {totalUrlCount === 0
                  ? "No external HTTP(S) or WebSocket URLs extracted."
                  : hideSafeUrls &&
                      urlCategoryFilter === "all" &&
                      urlCategoryCounts.safe > 0
                    ? `All ${urlCategoryCounts.safe} matching URL(s) are marked Safe (uncheck Hide Safe to inspect).`
                    : "No URLs match the current filter."}
              </div>
            ) : (
              <>
                {paginatedUrls.map((item, idx) => {
                  const cls = item.classification;
                  const isThreat = cls.category === "threat";
                  const canOpenUrl = isNavigableHttpUrl(item.url);
                  const cardKey = `${item.source}:${item.file}:${item.line}:${
                    urlCardIndexes.get(item) ?? idx
                  }`;
                  const isCopied = copiedUrlKey === cardKey;
                  const targetRule = cls.hostname || item.url;
                  const matchedRule = extractMatchedRuleFromReason(
                    cls.reason,
                    targetRule
                  );

                  return (
                    <article
                      key={cardKey}
                      className={`mb-1.5 rounded-md border border-wb-border border-l-4 bg-wb-elevated p-2 ${
                        URL_CATEGORY_CARD_BORDER[cls.category] ||
                        URL_CATEGORY_CARD_BORDER.other
                      }`}
                    >
                      {/* Badges Row */}
                      <div className="mb-1 flex flex-wrap items-center gap-1">
                        <span
                          title={cls.reason}
                          className={`rounded px-1.5 py-px font-mono text-[9px] font-bold uppercase ${
                            URL_CATEGORY_BADGE[cls.category] ||
                            URL_CATEGORY_BADGE.other
                          }`}
                        >
                          {cls.label}
                        </span>

                        {item.source === "css" && (
                          <span className="wb-badge-info rounded px-1 py-px font-mono text-[9px] font-bold">
                            CSS
                          </span>
                        )}

                        <span className="ml-auto font-mono text-[9px] text-wb-text-muted">
                          {isThreat && isCopied ? "Copied safely!" : ""}
                        </span>
                      </div>

                      {/* URL Display */}
                      <button
                        type="button"
                        onClick={() => {
                          if (isThreat) {
                            handleCopyUrl(item.url, cardKey);
                          } else {
                            jumpToLocation(item.file, item.line);
                          }
                        }}
                        title={
                          isThreat
                            ? `Threat URL (${cls.reason}) — click to copy safely without opening`
                            : `${cls.reason} — click to jump to ${item.file}:${item.line}`
                        }
                        className="block w-full text-left font-mono text-[11px] leading-snug hover:underline"
                      >
                        <FormattedUrlDisplay url={item.url} isThreat={isThreat} />
                      </button>

                      {/* Location Jump + Quick Actions Row */}
                      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-1 border-t border-wb-border-subtle pt-1">
                        <button
                          type="button"
                          onClick={() => jumpToLocation(item.file, item.line)}
                          className="inline-flex min-w-0 flex-1 items-center gap-1 truncate font-mono text-[10px] text-wb-text-secondary hover:text-wb-accent-text"
                          title={`Jump to ${item.file}:${item.line}`}
                        >
                          <FileCode className="h-3 w-3 shrink-0" />
                          <span className="truncate">
                            {item.file}:{item.line}
                          </span>
                          <span
                            title={getContextTooltip(item.context)}
                            className={`ml-1 shrink-0 rounded px-1 py-px text-[8px] font-bold ${
                              CTX_PILL[item.context] || CTX_PILL.UNKNOWN
                            }`}
                          >
                            {item.context}
                          </span>
                        </button>

                        <div className="flex shrink-0 items-center gap-1">
                          {canOpenUrl && (
                            <a
                              href={item.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              title={
                                isThreat
                                  ? `Open threat URL in new tab (caution: ${cls.reason})`
                                  : `Open ${item.url} in new tab`
                              }
                              className={`inline-flex items-center gap-0.5 rounded px-1.5 py-px font-mono text-[9px] transition ${
                                isThreat
                                  ? "wb-badge-critical hover:opacity-85"
                                  : "border border-wb-border bg-wb-surface text-wb-accent-text hover:border-wb-accent hover:bg-wb-elevated"
                              }`}
                            >
                              <ExternalLink className="h-2.5 w-2.5" />
                              <span>Open</span>
                            </a>
                          )}

                          <button
                            type="button"
                            onClick={() => handleCopyUrl(item.url, cardKey)}
                            title="Copy URL to clipboard"
                            className="inline-flex items-center gap-0.5 rounded border border-wb-border bg-wb-surface px-1.5 py-px font-mono text-[9px] text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                          >
                            {isCopied ? (
                              <Check className="h-2.5 w-2.5 text-emerald-500" />
                            ) : (
                              <Copy className="h-2.5 w-2.5" />
                            )}
                            <span>{isCopied ? "Copied" : "Copy"}</span>
                          </button>

                          {cls.isWatchlist ? (
                            <button
                              type="button"
                              onClick={() => removeWatchlistRule(matchedRule)}
                              title={`Remove "${matchedRule}" from Watchlist`}
                              className="wb-badge-critical inline-flex items-center gap-0.5 rounded px-1.5 py-px font-mono text-[9px] font-semibold hover:opacity-85"
                            >
                              <Ban className="h-2.5 w-2.5" />
                              <span>Unblock</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => addWatchlistRule(targetRule)}
                              title={`Add "${targetRule}" to Watchlist`}
                              className="inline-flex items-center gap-0.5 rounded border border-wb-border bg-wb-surface px-1.5 py-px font-mono text-[9px] text-wb-danger-text hover:bg-wb-elevated"
                            >
                              <Ban className="h-2.5 w-2.5" />
                              <span>Block</span>
                            </button>
                          )}

                          {cls.isWhitelist ? (
                            <button
                              type="button"
                              onClick={() => removeWhitelistRule(matchedRule)}
                              title={`Remove "${matchedRule}" from Whitelist`}
                              className="wb-badge-success inline-flex items-center gap-0.5 rounded px-1.5 py-px font-mono text-[9px] font-semibold hover:opacity-85"
                            >
                              <ShieldCheck className="h-2.5 w-2.5" />
                              <span>Unallow</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => addWhitelistRule(targetRule)}
                              title={`Add "${targetRule}" to Whitelist`}
                              className="inline-flex items-center gap-0.5 rounded border border-wb-border bg-wb-surface px-1.5 py-px font-mono text-[9px] text-emerald-500 hover:bg-wb-elevated"
                            >
                              <ShieldCheck className="h-2.5 w-2.5" />
                              <span>Allow</span>
                            </button>
                          )}
                        </div>
                      </div>
                    </article>
                  );
                })}

                {visibleClassifiedUrls.length > visibleLimit && (
                  <button
                    type="button"
                    onClick={() => setVisibleLimit((prev) => prev + PAGE_SIZE)}
                    className="mt-1 mb-2 w-full rounded-md border border-wb-border bg-wb-surface px-3 py-1.5 font-mono text-[11px] font-semibold text-wb-accent-text transition hover:border-wb-accent hover:bg-wb-elevated"
                  >
                    Show{" "}
                    {Math.min(
                      PAGE_SIZE,
                      visibleClassifiedUrls.length - visibleLimit
                    )}{" "}
                    more ({visibleClassifiedUrls.length - visibleLimit}{" "}
                    remaining)
                  </button>
                )}
              </>
            )}
          </div>
        )}

        {rightTab === "search" && (
          <div>
            {/* Active Permission Audit Context Banner */}
            {activePermissionAudit && (
              <div className="wb-banner-info mb-2 rounded-md p-2 text-[11px]">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-mono font-bold">
                      Permission Audit: {activePermissionAudit.permission}
                    </div>
                    {activePermissionAudit.isImplicit &&
                      activePermissionAudit.implicitReason && (
                        <p className="mt-0.5 text-[10px] leading-snug opacity-90">
                          {activePermissionAudit.implicitReason}
                        </p>
                      )}
                    {activePermissionAudit.includesDnrStatic &&
                      dnrSummary?.totalRules > 0 && (
                        <p className="mt-0.5 text-[10px] opacity-85">
                          Also backed by {dnrSummary.totalRules} static DNR JSON
                          rule(s).
                        </p>
                      )}
                  </div>
                  <button
                    type="button"
                    onClick={clearPermissionAudit}
                    className="shrink-0 rounded p-0.5 transition-opacity hover:opacity-75"
                    title="Dismiss Permission Audit banner"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>

                {activePermissionAudit.regexPattern &&
                  globalSearchOptions.scope !== "all" && (
                    <button
                      type="button"
                      onClick={() =>
                        auditPermission(activePermissionAudit.permission, "all")
                      }
                      className="wb-badge-info mt-1.5 rounded px-2 py-0.5 font-mono text-[10px] font-semibold hover:opacity-85"
                    >
                      Search All Files (incl. Vendor)
                    </button>
                  )}
              </div>
            )}

            <form
              onSubmit={handleGlobalSearchSubmit}
              className="mb-2 flex flex-col gap-1.5"
            >
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-wb-text-muted" />
                <input
                  ref={globalSearchInputRef}
                  data-global-search="true"
                  type="text"
                  value={globalSearchQuery}
                  onChange={handleGlobalSearchInputChange}
                  placeholder="Search across package files (Ctrl+Shift+F)..."
                  className="w-full rounded-md border border-wb-border bg-wb-base py-1 pr-7 pl-8 font-mono text-xs text-wb-text placeholder-wb-text-muted outline-none focus:border-wb-accent"
                />
                {globalSearchQuery && (
                  <button
                    type="button"
                    onClick={() => {
                      if (searchDebounceRef.current !== null) {
                        clearTimeout(searchDebounceRef.current);
                        searchDebounceRef.current = null;
                      }
                      clearGlobalSearch();
                      globalSearchInputRef.current?.focus();
                    }}
                    className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-wb-text-muted hover:text-wb-text"
                    title="Clear global search"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() =>
                      handleToggleSearchOption({
                        caseSensitive: !globalSearchOptions.caseSensitive,
                      })
                    }
                    title="Match Case"
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                      globalSearchOptions.caseSensitive
                        ? "border-wb-accent bg-wb-accent text-white"
                        : "border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                    }`}
                  >
                    Aa
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      handleToggleSearchOption({
                        isRegex: !globalSearchOptions.isRegex,
                      })
                    }
                    title="Regular Expression"
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                      globalSearchOptions.isRegex
                        ? "border-wb-accent bg-wb-accent text-white"
                        : "border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                    }`}
                  >
                    .*
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      handleToggleSearchOption({
                        wholeWord: !globalSearchOptions.wholeWord,
                      })
                    }
                    title="Whole Word"
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                      globalSearchOptions.wholeWord
                        ? "border-wb-accent bg-wb-accent text-white"
                        : "border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                    }`}
                  >
                    \b
                  </button>
                </div>

                <div className="inline-flex overflow-hidden rounded border border-wb-border bg-wb-base font-mono text-[10px] font-semibold">
                  {[
                    ["all", "All"],
                    ["core", "Core"],
                    ["selected", "Selected"],
                  ].map(([scopeId, label]) => (
                    <button
                      key={scopeId}
                      type="button"
                      onClick={() =>
                        handleToggleSearchOption({ scope: scopeId })
                      }
                      className={`px-2 py-0.5 transition ${
                        globalSearchOptions.scope === scopeId
                          ? "bg-wb-accent text-white"
                          : "text-wb-text-secondary hover:bg-wb-surface hover:text-wb-text"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </form>

            {globalSearchError && (
              <div className="wb-banner-danger mb-2 rounded-md p-2 font-mono text-[11px]">
                {globalSearchError}
              </div>
            )}

            {isSearching && (
              <div className="mb-2 flex items-center gap-2 rounded-md border border-wb-border bg-wb-base px-3 py-2 text-xs text-wb-accent-text">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                <span>Searching cached package files...</span>
              </div>
            )}

            {!isSearching && !globalSearchError && !globalSearchResults && (
              <div className="rounded-md border border-wb-border bg-wb-base p-4 text-center text-xs text-wb-text-muted">
                Enter a literal string or regex to search across canonical file
                contents inside the Web Worker, or click any manifest permission
                pill above.
              </div>
            )}

            {!isSearching && globalSearchResults && (
              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px] text-wb-text-secondary">
                  <span>
                    {globalSearchResults.totalMatches}
                    {globalSearchResults.hasCappedFileCounts ? "+" : ""} match
                    {globalSearchResults.totalMatches === 1 ? "" : "es"} in{" "}
                    {globalSearchResults.matchedFileCount} file
                    {globalSearchResults.matchedFileCount === 1 ? "" : "s"} (
                    {globalSearchResults.scannedFileCount} scanned ·{" "}
                    {globalSearchResults.durationMs}ms)
                  </span>

                  {searchGroups.length > 0 && (
                    <button
                      type="button"
                      onClick={toggleCollapseAllSearch}
                      className="rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 font-mono text-[10px] text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                    >
                      {allSearchGroupsCollapsed ? "Expand All" : "Collapse All"}
                    </button>
                  )}
                </div>

                {searchGroups.length === 0 ? (
                  <div className="rounded-md border border-wb-border bg-wb-base p-4 text-center text-xs text-wb-text-muted">
                    No matches for &ldquo;{globalSearchResults.query}&rdquo;.
                  </div>
                ) : (
                  searchGroups.map((group) => {
                    const primaryCtx = group.contexts?.[0] ?? "UNKNOWN";
                    const isCollapsed = collapsedSearchFiles.has(group.file);
                    const collapseLongHits =
                      globalSearchResults.matchedFileCount > 4 &&
                      !expandedHitFiles.has(group.file) &&
                      group.hits.length > INITIAL_HITS_WHEN_MANY_FILES;
                    const visibleHits = collapseLongHits
                      ? group.hits.slice(0, INITIAL_HITS_WHEN_MANY_FILES)
                      : group.hits;
                    const hiddenStoredHits =
                      group.hits.length - visibleHits.length;

                    return (
                      <div
                        key={group.file}
                        className="mb-1.5 overflow-hidden rounded-md border border-wb-border bg-wb-elevated"
                      >
                        <button
                          type="button"
                          onClick={() => toggleSingleSearchGroup(group.file)}
                          className="flex w-full items-center justify-between gap-1.5 border-b border-wb-border-subtle bg-wb-chrome px-2 py-1 text-left transition-colors hover:bg-wb-surface"
                        >
                          {isCollapsed ? (
                            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-wb-text-muted" />
                          ) : (
                            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-wb-text-secondary" />
                          )}
                          <span
                            className="min-w-0 flex-1 truncate font-mono text-[11px] font-semibold text-wb-text"
                            title={group.file}
                          >
                            {group.file}
                          </span>
                          {primaryCtx !== "UNKNOWN" && (
                            <span
                              title={getContextTooltip(primaryCtx)}
                              className={`shrink-0 rounded px-1 py-px font-mono text-[9px] font-bold ${
                                CTX_PILL[primaryCtx] || CTX_PILL.UNKNOWN
                              }`}
                            >
                              {primaryCtx}
                            </span>
                          )}
                          <span
                            title={
                              group.countCapped
                                ? "200+ matches in this file (counting capped for speed)"
                                : `${group.totalInFile} match(es) in this file`
                            }
                            className="wb-badge-info shrink-0 rounded px-1.5 py-px font-mono text-[10px] font-semibold"
                          >
                            {group.totalInFile}
                            {group.countCapped ? "+" : ""}
                          </span>
                        </button>

                        {!isCollapsed && (
                          <div className="divide-y divide-wb-border-subtle">
                            {group.hits.length === 0 ? (
                              <button
                                type="button"
                                onClick={() =>
                                  jumpToLocation(
                                    group.file,
                                    group.firstMatchLine || 1
                                  )
                                }
                                className="flex w-full items-center justify-between gap-2 bg-wb-base px-2.5 py-1.5 text-left font-mono text-[11px] text-wb-accent-text hover:bg-wb-accent-soft"
                              >
                                <span>
                                  Open at L{group.firstMatchLine || 1} (
                                  {group.totalInFile}
                                  {group.countCapped ? "+" : ""} matches;
                                  preview cap reached)
                                </span>
                                <span className="text-[10px] text-wb-text-muted">
                                  Jump &rarr;
                                </span>
                              </button>
                            ) : (
                              <>
                                {visibleHits.map((hit, idx) => (
                                  <button
                                    key={`${group.file}:${hit.line}:${hit.column}:${idx}`}
                                    type="button"
                                    onClick={() =>
                                      jumpToLocation(group.file, hit.line)
                                    }
                                    className="flex w-full items-start gap-2 bg-wb-base px-2 py-1 text-left font-mono text-[11px] text-wb-text transition hover:bg-wb-accent-soft"
                                  >
                                    <span className="w-10 shrink-0 text-[10px] font-semibold text-wb-accent-text">
                                      L{hit.line}
                                    </span>
                                    <span className="min-w-0 flex-1 break-all text-[11px] leading-snug text-wb-text-secondary">
                                      <HighlightedPreview
                                        preview={hit.preview}
                                        matchStart={hit.matchStart}
                                        matchEnd={hit.matchEnd}
                                      />
                                    </span>
                                  </button>
                                ))}

                                {hiddenStoredHits > 0 && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      expandAllHitsInFile(group.file)
                                    }
                                    className="w-full bg-wb-chrome px-2.5 py-1 text-center font-mono text-[10px] font-semibold text-wb-accent-text hover:bg-wb-surface"
                                  >
                                    Show {hiddenStoredHits} more in this file
                                  </button>
                                )}

                                {!collapseLongHits &&
                                  group.totalInFile > group.hits.length && (
                                    <div className="bg-wb-chrome/70 px-2.5 py-1 text-center font-mono text-[10px] text-wb-text-muted">
                                      Showing {group.hits.length} of{" "}
                                      {group.totalInFile}
                                      {group.countCapped ? "+" : ""} matches —
                                      open file and press Ctrl+F for all
                                    </div>
                                  )}
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}