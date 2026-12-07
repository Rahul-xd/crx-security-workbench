import { useEffect, useMemo, useRef, useState } from "react";
import {
  Shield,
  TriangleAlert,
  Globe,
  Search,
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
  MEDIUM: "border-l-yellow-500",
  LOW: "border-l-sky-500",
  INFO: "border-l-sky-500",
};

const RISK_PILL = {
  CRITICAL: "bg-red-600 text-white",
  HIGH: "bg-orange-600 text-white",
  MEDIUM: "bg-yellow-600 text-slate-950",
  LOW: "bg-sky-600 text-white",
  INFO: "bg-sky-700 text-white",
};

const CTX_PILL = {
  SW: "bg-red-950 text-red-200 border border-red-800",
  CS_ISOLATED: "bg-orange-950 text-orange-200 border border-orange-800",
  CS_MAIN: "bg-amber-950 text-amber-200 border border-amber-700",
  UI: "bg-blue-950 text-blue-200 border border-blue-800",
  OFFSCREEN: "bg-cyan-950 text-cyan-200 border border-cyan-800",
  SANDBOX: "bg-fuchsia-950 text-fuchsia-200 border border-fuchsia-800",
  WAR: "bg-purple-950 text-purple-200 border border-purple-800",
  UNKNOWN: "bg-slate-800 text-slate-300 border border-slate-700",
};

const ENTRYPOINT_STATUS_STYLE = {
  INCLUDED: "border-emerald-800/80 bg-emerald-950/70 text-emerald-300",
  SKIPPED: "border-amber-700/80 bg-amber-950/70 text-amber-300",
  MISSING: "border-red-700/80 bg-red-950/80 text-red-200",
};

const URL_CATEGORY_CARD_BORDER = {
  threat: "border-l-red-500 border-red-900/70",
  flagged: "border-l-orange-500 border-orange-950/80",
  script: "border-l-amber-400 border-amber-950/80",
  http: "border-l-yellow-500 border-yellow-950/80",
  other: "border-l-slate-700 border-slate-800",
  safe: "border-l-emerald-700 border-slate-800",
};

const URL_CATEGORY_BADGE = {
  threat: "border-red-600 bg-red-950/90 text-red-200",
  flagged: "border-orange-700 bg-orange-950/90 text-orange-200",
  script: "border-amber-700 bg-amber-950/90 text-amber-200",
  http: "border-yellow-700 bg-yellow-950/80 text-yellow-200",
  other: "border-slate-700 bg-slate-800 text-slate-300",
  safe: "border-emerald-800 bg-emerald-950/80 text-emerald-300",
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
  if (!trimmed || /\s/.test(trimmed) || trimmed.includes("*") || trimmed.includes("${")) {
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
      className="mt-1.5 flex w-full items-center gap-2 rounded border border-slate-700/80 bg-slate-950/90 px-2 py-1.5 text-left font-mono text-[11px] text-slate-200 transition hover:border-sky-500 hover:bg-sky-950/50"
    >
      <span className="w-11 shrink-0 text-[9px] font-bold tracking-wide text-slate-400">
        {roleLabel}
      </span>
      <span className="min-w-0 flex-1 truncate">
        {endpoint.file}:{endpoint.line}{" "}
        <span className="text-slate-400">({endpoint.api})</span>
      </span>
      <span
        title={getContextTooltip(endpoint.context)}
        className={`shrink-0 rounded px-1.5 py-0.5 text-[9px] font-bold ${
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
  const end = Math.max(start, Math.min(safeText.length, Number(matchEnd) || start));

  if (end <= start) {
    return <span>{safeText}</span>;
  }

  return (
    <span>
      {safeText.slice(0, start)}
      <mark className="rounded bg-sky-500/35 px-0.5 text-sky-100">
        {safeText.slice(start, end)}
      </mark>
      {safeText.slice(end)}
    </span>
  );
}

function FormattedUrlDisplay({ url, isThreat }) {
  const { protoPrefix, authority, rest } = splitUrlForDisplay(url);

  if (!authority) {
    return (
      <span className={isThreat ? "text-red-200" : "text-sky-300"}>{url}</span>
    );
  }

  return (
    <span className="break-all">
      <span className={isThreat ? "text-red-400/80" : "text-slate-400"}>
        {protoPrefix}
      </span>
      <strong className={isThreat ? "font-bold text-red-200" : "font-bold text-sky-200"}>
        {authority}
      </strong>
      <span className={isThreat ? "text-red-300/90" : "text-sky-300/85"}>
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
  const activePermissionAudit = useWorkbenchStore((s) => s.activePermissionAudit);

  const setRightTab = useWorkbenchStore((s) => s.setRightTab);
  const toggleFlowsThisFileOnly = useWorkbenchStore((s) => s.toggleFlowsThisFileOnly);
  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);
  const setGlobalSearchQuery = useWorkbenchStore((s) => s.setGlobalSearchQuery);
  const setGlobalSearchOptions = useWorkbenchStore((s) => s.setGlobalSearchOptions);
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

  const [riskFilter, setRiskFilter] = useState("ALL");
  const [findingSevFilter, setFindingSevFilter] = useState("ALL");
  const [urlFilter, setUrlFilter] = useState("");
  const [urlCategoryFilter, setUrlCategoryFilter] = useState("all");
  const [copiedUrlKey, setCopiedUrlKey] = useState(null);
  const [entrypointsOpen, setEntrypointsOpen] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(PAGE_SIZE);

  // Watchlist / Whitelist Manager drawer state
  const [listsDrawerOpen, setListsDrawerOpen] = useState(false);
  const [activeListTab, setActiveListTab] = useState("watchlist");
  const [newRuleDraft, setNewRuleDraft] = useState("");
  const [importDraft, setImportDraft] = useState("");
  const [listsNotice, setListsNotice] = useState(null);
  const [copiedListsJson, setCopiedListsJson] = useState(false);

  // Collapsible Global Search file group state
  const [collapsedSearchFiles, setCollapsedSearchFiles] = useState(() => new Set());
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

  // Reset per-query collapse/expand state whenever a new Global Search result arrives
  useEffect(() => {
    setCollapsedSearchFiles(new Set());
    setExpandedHitFiles(new Set());
  }, [globalSearchResults]);

  // Reset 100-card pagination when report, tab, or any filter changes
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

  // Listen for Ctrl+Shift+F focus request and Esc close-overlay event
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
    };

    window.addEventListener("crx-wb:focus-global-search", onFocusGlobalSearch);
    window.addEventListener("crx-wb:close-overlays", onCloseOverlays);
    return () => {
      window.removeEventListener("crx-wb:focus-global-search", onFocusGlobalSearch);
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

  // Reactive offline URL classification combining JS/code URLs + CSS-sourced URLs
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

  const permissions = meta?.permissions ?? [];
  const optionalPermissions = meta?.optionalPermissions ?? [];
  const hostPermissions = meta?.hostPermissions ?? [];
  const totalUrlCount = classifiedAllUrls.length;
  const threatUrlCount = urlCategoryCounts.threat;

  const dnrHasCritical = Boolean(dnrSummary && dnrSummary.securityHeaderStrips > 0);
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
      showTempListsNotice(`Loaded "${file.name}" — choose Merge or Replace below.`);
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

    let tooltip = isOptional ? `Optional permission: ${perm}` : `Permission: ${perm}`;
    if (usage) {
      if (isImplicit) {
        tooltip = `${perm} (implicit) — ${usage.implicitReason || "Behavioral permission"}. Click to search related APIs.`;
      } else if (usage.dnrStaticRules > 0) {
        tooltip = `${perm}: ${usage.jsCount} core JS hit(s) + ${usage.dnrStaticRules} static DNR rule(s). Click to search core JS usages.`;
      } else {
        tooltip = `${perm}: ${usage.jsCount} hit(s) across ${usage.fileCount} core JS file(s). Click to audit usages.`;
      }
    }

    let pillClasses;
    if (isUnused) {
      pillClasses =
        "border-amber-600/90 bg-amber-950/75 text-amber-200 hover:border-amber-400 hover:bg-amber-900/70";
    } else if (isSensitive) {
      pillClasses =
        "border-orange-700/80 bg-orange-950/80 text-orange-200 hover:border-orange-400 hover:bg-orange-900/80";
    } else {
      pillClasses =
        "border-slate-700 bg-slate-800 text-slate-300 hover:border-sky-500 hover:bg-slate-700";
    }

    return (
      <button
        key={`${isOptional ? "opt" : "req"}-${perm}`}
        type="button"
        onClick={() => auditPermission(perm, "core")}
        title={tooltip}
        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${pillClasses}`}
      >
        <span>{perm}</span>
        {isOptional && (
          <span className="text-[8px] font-normal text-slate-400">opt</span>
        )}
        {usage &&
          (isImplicit ? (
            <span className="text-[9px] font-normal text-slate-400">implicit</span>
          ) : (
            <span
              className={
                isUnused
                  ? "text-[9px] font-bold text-amber-300"
                  : "text-[9px] opacity-80"
              }
            >
              · {count}
            </span>
          ))}
      </button>
    );
  };

  const activeListItems = activeListTab === "watchlist" ? urlWatchlist : urlWhitelist;

  return (
    <aside className="flex min-h-0 flex-col bg-slate-900/90">
      {/* Compact Manifest Surface + Clickable Permission Pills + DNR + Entrypoints */}
      {meta && (
        <div className="shrink-0 border-b border-slate-800 bg-slate-950/70 px-3 py-2">
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[10px] font-bold tracking-wider text-slate-400 uppercase">
              <Lock className="h-3 w-3 text-sky-400" />
              <span>Manifest Surface</span>
            </span>

            <div className="flex items-center gap-2">
              {entrypointStats.total > 0 && (
                <button
                  type="button"
                  onClick={() => setEntrypointsOpen((prev) => !prev)}
                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                    entrypointStats.missing > 0
                      ? "border-red-700/80 bg-red-950/70 text-red-200 hover:bg-red-900/80"
                      : entrypointStats.skipped > 0
                        ? "border-amber-700/80 bg-amber-950/70 text-amber-200 hover:bg-amber-900/80"
                        : "border-slate-700 bg-slate-800/80 text-slate-300 hover:bg-slate-700"
                  }`}
                  title="Inspect manifest-referenced entrypoints cross-check"
                >
                  <ListChecks className="h-3 w-3" />
                  <span>
                    Entrypoints ({entrypointStats.total}
                    {entrypointStats.missing > 0 ? ` · ${entrypointStats.missing} miss` : ""})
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
                className="font-mono text-[10px] text-sky-400 hover:underline"
              >
                manifest.json
              </button>
            </div>
          </div>

          <div className="flex max-h-24 flex-wrap gap-1 overflow-y-auto">
            {permissions.length === 0 &&
              optionalPermissions.length === 0 &&
              hostPermissions.length === 0 &&
              (!dnrSummary || dnrSummary.totalRulesets === 0) && (
                <span className="font-mono text-[10px] text-slate-500">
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
                      ? "rounded border border-red-700/80 bg-red-950/80 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-200"
                      : "rounded border border-sky-900 bg-sky-950/70 px-1.5 py-0.5 font-mono text-[10px] text-sky-200"
                  }
                >
                  {host}
                </span>
              );
            })}

            {meta.externallyConnectable && (
              <span className="rounded border border-fuchsia-700/80 bg-fuchsia-950/80 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-fuchsia-200">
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
                    ? "rounded border border-red-600 bg-red-950/90 px-1.5 py-0.5 font-mono text-[10px] font-bold text-red-200 hover:bg-red-900"
                    : dnrHasHigh
                      ? "rounded border border-amber-600 bg-amber-950/90 px-1.5 py-0.5 font-mono text-[10px] font-bold text-amber-200 hover:bg-amber-900"
                      : "rounded border border-sky-800 bg-sky-950/80 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-200 hover:bg-sky-900"
                }
              >
                DNR: {dnrSummary.totalRulesets}{" "}
                {dnrSummary.totalRulesets === 1 ? "ruleset" : "rulesets"} /{" "}
                {dnrSummary.totalRules} rules
              </button>
            )}
          </div>

          {/* Collapsible Manifest Entrypoints Cross-Check */}
          {entrypointsOpen && manifestEntrypoints.length > 0 && (
            <div className="mt-2 max-h-36 overflow-auto rounded border border-slate-800 bg-slate-900/90 p-1.5">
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
                  className="mb-1 flex w-full items-center gap-1.5 rounded px-1.5 py-1 text-left font-mono text-[10px] text-slate-200 last:mb-0 hover:bg-slate-800"
                >
                  <span
                    className={`shrink-0 rounded border px-1 py-0.5 text-[9px] font-bold ${
                      ENTRYPOINT_STATUS_STYLE[ep.status] || ENTRYPOINT_STATUS_STYLE.SKIPPED
                    }`}
                  >
                    {ep.status}
                  </span>
                  <span className="min-w-0 flex-1 truncate">{ep.path}</span>
                  <span className="shrink-0 text-[9px] text-slate-500">{ep.role}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* 4 Inspector Tabs */}
      <div className="grid shrink-0 grid-cols-4 border-b border-slate-800 bg-slate-950/50">
        <button
          type="button"
          onClick={() => setRightTab("flows")}
          className={`flex items-center justify-center gap-1 border-b-2 px-1.5 py-2 text-[10px] font-bold tracking-wide uppercase transition ${
            rightTab === "flows"
              ? "border-sky-400 bg-sky-500/10 text-sky-300"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Shield className="h-3 w-3 shrink-0" />
          <span className="truncate">Flows ({flows.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("findings")}
          className={`flex items-center justify-center gap-1 border-b-2 px-1.5 py-2 text-[10px] font-bold tracking-wide uppercase transition ${
            rightTab === "findings"
              ? "border-sky-400 bg-sky-500/10 text-sky-300"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <TriangleAlert className="h-3 w-3 shrink-0" />
          <span className="truncate">Findings ({findings.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("urls")}
          className={`flex items-center justify-center gap-1 border-b-2 px-1.5 py-2 text-[10px] font-bold tracking-wide uppercase transition ${
            rightTab === "urls"
              ? "border-sky-400 bg-sky-500/10 text-sky-300"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Globe className={`h-3 w-3 shrink-0 ${threatUrlCount > 0 ? "text-red-400" : ""}`} />
          <span className="truncate">URLs ({totalUrlCount})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("search")}
          className={`flex items-center justify-center gap-1 border-b-2 px-1.5 py-2 text-[10px] font-bold tracking-wide uppercase transition ${
            rightTab === "search"
              ? "border-sky-400 bg-sky-500/10 text-sky-300"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Search className="h-3 w-3 shrink-0" />
          <span className="truncate">
            Search
            {globalSearchResults
              ? ` (${globalSearchResults.totalMatches}${globalSearchResults.hasCappedFileCounts ? "+" : ""})`
              : ""}
          </span>
        </button>
      </div>

      {/* Tab Body */}
      <div className="min-h-0 flex-1 overflow-auto p-2.5">
        {rightTab === "flows" && (
          <div>
            {(flows.length > 0 || flowChains.length > 0) && (
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-1.5">
                <div className="flex flex-wrap gap-1">
                  {["ALL", "CRITICAL", "HIGH", "MEDIUM", "INFO"].map((lvl) => (
                    <button
                      key={lvl}
                      type="button"
                      onClick={() => setRiskFilter(lvl)}
                      className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        riskFilter === lvl
                          ? "bg-sky-600 text-white"
                          : "border border-slate-700 bg-slate-800/80 text-slate-400 hover:text-slate-200"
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
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold transition disabled:cursor-not-allowed disabled:opacity-40 ${
                    flowsThisFileOnly
                      ? "border-sky-500 bg-sky-950 text-sky-200"
                      : "border-slate-700 bg-slate-800/80 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  <Filter className="h-2.5 w-2.5" />
                  <span>This File ({flowsForActiveFileCount})</span>
                </button>
              </div>
            )}

            {filteredChains.length > 0 && (
              <section className="mb-3">
                <div className="mb-1.5 flex items-center justify-between font-mono text-[10px] font-bold tracking-wider text-red-300 uppercase">
                  <span>Multi-Hop Chains ({filteredChains.length})</span>
                  <span className="text-[9px] font-normal text-slate-500">
                    Escalating 2-hop relays
                  </span>
                </div>

                {filteredChains.map((chain) => (
                  <article
                    key={chain.id}
                    className={`mb-2.5 rounded-md border border-slate-700/90 border-l-4 bg-slate-900/95 p-2.5 ${
                      RISK_CARD_BORDER[chain.risk] || "border-l-orange-500"
                    }`}
                  >
                    <div className="mb-1 flex flex-wrap items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-extrabold ${
                          RISK_PILL[chain.risk] || RISK_PILL.HIGH
                        }`}
                      >
                        {chain.risk}
                      </span>
                      <span className="rounded border border-fuchsia-700/80 bg-fuchsia-950/80 px-1.5 py-0.5 font-mono text-[9px] font-bold text-fuchsia-200">
                        2-HOP
                      </span>
                      <span className="font-mono text-[11px] font-semibold text-slate-100">
                        {chain.route}
                      </span>
                    </div>

                    <p className="text-xs leading-snug text-slate-300">{chain.reason}</p>

                    <div className="mt-1 font-mono text-[10px] text-sky-300/90">
                      {chain.hop1.channel} [{chain.hop1.key}] &rarr; {chain.hop2.channel} [
                      {chain.hop2.key}]
                    </div>

                    <HopButton
                      roleLabel="ORIGIN"
                      endpoint={chain.hop1.sender}
                      onJump={jumpToLocation}
                    />

                    <div className="mt-1.5 flex w-full items-center gap-1.5 rounded border border-slate-700/80 bg-slate-950/90 px-2 py-1.5 font-mono text-[11px] text-slate-200">
                      <span className="w-11 shrink-0 text-[9px] font-bold tracking-wide text-amber-400">
                        RELAY
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          jumpToLocation(chain.hop1.receiver.file, chain.hop1.receiver.line)
                        }
                        title={`Jump to relay receiver ${chain.hop1.receiver.file}:${chain.hop1.receiver.line} (${chain.hop1.receiver.api})`}
                        className="min-w-0 flex-1 truncate text-left transition hover:text-sky-300 hover:underline"
                      >
                        {chain.hop1.receiver.file}:{chain.hop1.receiver.line}
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          jumpToLocation(chain.hop2.sender.file, chain.hop2.sender.line)
                        }
                        title={`Jump to relay forwarder ${chain.hop2.sender.file}:${chain.hop2.sender.line} (${chain.hop2.sender.api})`}
                        className="shrink-0 rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-sky-300 transition hover:border-sky-500 hover:bg-sky-950/60"
                      >
                        &rarr; L{chain.hop2.sender.line}
                      </button>
                      <span
                        title={getContextTooltip(chain.hop1.receiver.context)}
                        className={`shrink-0 rounded px-1.5 py-0.5 text-[9px] font-bold ${
                          CTX_PILL[chain.hop1.receiver.context] || CTX_PILL.UNKNOWN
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
                      <div className="mt-2 font-mono text-[10px] text-orange-300">
                        Target Sinks: {chain.targetSinks.join(", ")}
                      </div>
                    )}
                  </article>
                ))}
              </section>
            )}

            {filteredFlows.length === 0 && filteredChains.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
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
                    className={`mb-2.5 rounded-md border border-slate-800 border-l-4 bg-slate-900 p-2.5 ${
                      RISK_CARD_BORDER[flow.risk] || "border-l-slate-500"
                    }`}
                  >
                    <div className="mb-1 flex flex-wrap items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-extrabold ${
                          RISK_PILL[flow.risk] || RISK_PILL.INFO
                        }`}
                      >
                        {flow.risk}
                      </span>
                      <span className="font-mono text-[11px] font-semibold text-slate-100">
                        {flow.channel}
                      </span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
                        key=&ldquo;{flow.key}&rdquo;
                      </span>
                      {(flow.occurrences ?? 1) > 1 && (
                        <span
                          title={`Deduplicated across ${flow.occurrences} call sites between these files`}
                          className="rounded border border-slate-700 bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-300"
                        >
                          &times;{flow.occurrences}
                        </span>
                      )}
                    </div>

                    <p className="text-xs leading-snug text-slate-300">{flow.reason}</p>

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
                      <div className="mt-2 font-mono text-[10px] text-orange-300">
                        Nearby Sinks: {flow.receiver.nearbySinks.join(", ")}
                      </div>
                    )}
                  </article>
                ))}

                {filteredFlows.length > visibleLimit && (
                  <button
                    type="button"
                    onClick={() => setVisibleLimit((prev) => prev + PAGE_SIZE)}
                    className="mt-1 mb-2 w-full rounded-md border border-slate-700 bg-slate-800/90 px-3 py-1.5 font-mono text-[11px] font-semibold text-sky-300 transition hover:border-sky-500 hover:bg-slate-800 hover:text-sky-200"
                  >
                    Show {Math.min(PAGE_SIZE, filteredFlows.length - visibleLimit)} more (
                    {filteredFlows.length - visibleLimit} remaining)
                  </button>
                )}
              </>
            ) : null}

            {omittedWildcardFlows > 0 && (
              <div className="mt-2 rounded-md border border-slate-800 bg-slate-950/60 px-2.5 py-1.5 font-mono text-[10px] leading-snug text-slate-400">
                Capped wildcard INFO flows at 60 ({omittedWildcardFlows} additional wildcard INFO
                edges omitted; all CRITICAL/HIGH/MEDIUM and keyed flows are shown).
              </div>
            )}
          </div>
        )}

        {rightTab === "findings" && (
          <div>
            {findings.length > 0 && (
              <div className="mb-2.5 flex flex-wrap gap-1">
                {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setFindingSevFilter(sev)}
                    className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      findingSevFilter === sev
                        ? "bg-sky-600 text-white"
                        : "border border-slate-700 bg-slate-800/80 text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            )}

            {filteredFindings.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                {findings.length === 0
                  ? "No static security or policy findings triggered."
                  : `No findings with severity "${findingSevFilter}".`}
              </div>
            ) : (
              <>
                {paginatedFindings.map((item) => (
                  <article
                    key={item.id}
                    className={`mb-2.5 rounded-md border border-slate-800 border-l-4 bg-slate-900 p-2.5 ${
                      RISK_CARD_BORDER[item.severity] || "border-l-slate-500"
                    }`}
                  >
                    <div className="mb-1 flex flex-wrap items-center gap-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-extrabold ${
                          RISK_PILL[item.severity] || RISK_PILL.LOW
                        }`}
                      >
                        {item.severity}
                      </span>
                      <span className="font-mono text-[11px] font-semibold break-all text-slate-100">
                        {item.ruleId}
                      </span>
                    </div>

                    <p className="mb-2 text-xs leading-snug text-slate-300">{item.message}</p>

                    <button
                      type="button"
                      onClick={() => jumpToLocation(item.file, item.line)}
                      className="flex w-full items-center gap-2 rounded border border-slate-700/80 bg-slate-950/90 px-2 py-1.5 text-left font-mono text-[11px] text-slate-200 transition hover:border-sky-500 hover:bg-sky-950/50"
                    >
                      <span className="min-w-0 flex-1 truncate">
                        {item.file}:{item.line}
                      </span>
                      <span
                        title={getContextTooltip(item.context)}
                        className={`shrink-0 rounded px-1.5 py-0.5 text-[9px] font-bold ${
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
                    className="mt-1 mb-2 w-full rounded-md border border-slate-700 bg-slate-800/90 px-3 py-1.5 font-mono text-[11px] font-semibold text-sky-300 transition hover:border-sky-500 hover:bg-slate-800 hover:text-sky-200"
                  >
                    Show {Math.min(PAGE_SIZE, filteredFindings.length - visibleLimit)} more (
                    {filteredFindings.length - visibleLimit} remaining)
                  </button>
                )}
              </>
            )}
          </div>
        )}

        {rightTab === "urls" && (
          <div>
            {/* URL Filter Bar + Hide Safe + Lists Manager Toggle */}
            <div className="mb-2 flex items-center gap-1.5">
              <div className="relative min-w-0 flex-1">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={urlFilter}
                  onChange={(e) => setUrlFilter(e.target.value)}
                  placeholder="Filter URLs, hosts, or files..."
                  className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pr-7 pl-8 text-xs text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500"
                />
                {urlFilter && (
                  <button
                    type="button"
                    onClick={() => setUrlFilter("")}
                    className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-slate-500 hover:text-slate-200"
                    title="Clear filter"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <button
                type="button"
                onClick={() => setListsDrawerOpen((prev) => !prev)}
                className={`inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-1.5 text-[11px] font-semibold transition ${
                  listsDrawerOpen
                    ? "border-sky-500 bg-sky-950 text-sky-200"
                    : "border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700"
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
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-1.5">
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
                          ? "bg-sky-600 text-white"
                          : cat.id === "threat" && count > 0
                            ? "border border-red-700/80 bg-red-950/70 text-red-200 hover:bg-red-900"
                            : "border border-slate-700 bg-slate-800/80 text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      {cat.label} {count}
                    </button>
                  );
                })}
              </div>

              <label
                className="flex cursor-pointer items-center gap-1 text-[10px] font-medium text-slate-400 select-none hover:text-slate-200"
                title="Hide XML namespaces, localhost, boilerplate, and whitelisted URLs when viewing All"
              >
                <input
                  type="checkbox"
                  checked={hideSafeUrls}
                  onChange={toggleHideSafeUrls}
                  className="h-3 w-3 accent-sky-500"
                />
                <span>Hide Safe</span>
              </label>
            </div>

            {/* Inline Watchlist / Whitelist Manager Drawer */}
            {listsDrawerOpen && (
              <div className="mb-3 rounded-lg border border-slate-700 bg-slate-950/90 p-2.5 text-xs">
                <input
                  ref={listsFileInputRef}
                  type="file"
                  accept=".json,.txt"
                  className="hidden"
                  onChange={handleImportListsFile}
                />

                <div className="mb-2 flex items-center justify-between gap-2">
                  <div className="inline-flex overflow-hidden rounded border border-slate-700 bg-slate-900 font-mono text-[10px] font-semibold">
                    <button
                      type="button"
                      onClick={() => setActiveListTab("watchlist")}
                      className={`px-2 py-1 transition ${
                        activeListTab === "watchlist"
                          ? "bg-red-700 text-white"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Watchlist ({urlWatchlist.length})
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveListTab("whitelist")}
                      className={`border-l border-slate-700 px-2 py-1 transition ${
                        activeListTab === "whitelist"
                          ? "bg-emerald-700 text-white"
                          : "text-slate-400 hover:text-slate-200"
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
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300 hover:bg-slate-700"
                    >
                      {copiedListsJson ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      <span>{copiedListsJson ? "Copied" : "Copy"}</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleExportListsJson}
                      title="Export charlotte-url-lists.json"
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300 hover:bg-slate-700"
                    >
                      <Download className="h-3 w-3" />
                      <span>Export</span>
                    </button>
                    <button
                      type="button"
                      disabled={activeListItems.length === 0}
                      onClick={() => clearDomainList(activeListTab)}
                      title={`Clear all ${activeListTab} rules`}
                      className="inline-flex items-center gap-0.5 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-red-300 hover:bg-red-950/70 disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <Trash2 className="h-3 w-3" />
                      <span>Clear</span>
                    </button>
                  </div>
                </div>

                {/* Add Single Rule */}
                <form onSubmit={handleAddSingleRule} className="mb-2 flex gap-1.5">
                  <input
                    type="text"
                    value={newRuleDraft}
                    onChange={(e) => setNewRuleDraft(e.target.value)}
                    placeholder={
                      activeListTab === "watchlist"
                        ? "Add domain, path, or keyword (e.g. evil.com)..."
                        : "Add trusted domain (e.g. googleapis.com)..."
                    }
                    className="min-w-0 flex-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500"
                  />
                  <button
                    type="submit"
                    disabled={!newRuleDraft.trim()}
                    className="inline-flex shrink-0 items-center gap-1 rounded bg-sky-600 px-2 py-1 text-[11px] font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <Plus className="h-3 w-3" />
                    <span>Add</span>
                  </button>
                </form>

                {/* Active Rule Chips */}
                <div className="mb-2.5 flex max-h-24 flex-wrap gap-1 overflow-y-auto rounded border border-slate-800 bg-slate-900/80 p-1.5">
                  {activeListItems.length === 0 ? (
                    <span className="font-mono text-[10px] text-slate-500">
                      No {activeListTab} rules configured.
                    </span>
                  ) : (
                    activeListItems.map((rule) => (
                      <span
                        key={rule}
                        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                          activeListTab === "watchlist"
                            ? "border-red-800 bg-red-950/80 text-red-200"
                            : "border-emerald-800 bg-emerald-950/80 text-emerald-200"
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
                          className="rounded hover:text-white"
                          title={`Remove ${rule}`}
                        >
                          <X className="h-2.5 w-2.5" />
                        </button>
                      </span>
                    ))
                  )}
                </div>

                {/* Bulk Paste / File Import */}
                <div className="border-t border-slate-800 pt-2">
                  <div className="mb-1 flex items-center justify-between">
                    <span className="text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                      Import JSON ({`{watchlist, whitelist}`}) or Plain Text
                    </span>
                    <button
                      type="button"
                      onClick={() => listsFileInputRef.current?.click()}
                      className="inline-flex items-center gap-1 text-[10px] text-sky-400 hover:underline"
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
                    className="w-full rounded border border-slate-700 bg-slate-900 p-1.5 font-mono text-[10px] text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500"
                  />

                  <div className="mt-1.5 flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-[10px] text-sky-300">
                      {listsNotice || ""}
                    </span>
                    <div className="flex shrink-0 gap-1.5">
                      <button
                        type="button"
                        disabled={!importDraft.trim()}
                        onClick={() => handleImportListsText("merge")}
                        className="rounded border border-sky-700 bg-sky-950 px-2 py-0.5 text-[10px] font-semibold text-sky-200 hover:bg-sky-900 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        Merge
                      </button>
                      <button
                        type="button"
                        disabled={!importDraft.trim()}
                        onClick={() => handleImportListsText("replace")}
                        className="rounded border border-amber-700 bg-amber-950 px-2 py-0.5 text-[10px] font-semibold text-amber-200 hover:bg-amber-900 disabled:cursor-not-allowed disabled:opacity-40"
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
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                {totalUrlCount === 0
                  ? "No external HTTP(S) or WebSocket URLs extracted."
                  : hideSafeUrls && urlCategoryFilter === "all" && urlCategoryCounts.safe > 0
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
                const matchedRule = extractMatchedRuleFromReason(cls.reason, targetRule);

                return (
                  <article
                    key={cardKey}
                    className={`mb-2 rounded-md border border-l-4 bg-slate-900 p-2 ${
                      URL_CATEGORY_CARD_BORDER[cls.category] || URL_CATEGORY_CARD_BORDER.other
                    }`}
                  >
                    {/* Badges Row */}
                    <div className="mb-1 flex flex-wrap items-center gap-1">
                      <span
                        title={cls.reason}
                        className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase ${
                          URL_CATEGORY_BADGE[cls.category] || URL_CATEGORY_BADGE.other
                        }`}
                      >
                        {cls.label}
                      </span>

                      {item.source === "css" && (
                        <span className="rounded border border-cyan-800 bg-cyan-950 px-1 py-0.5 font-mono text-[9px] font-bold text-cyan-200">
                          CSS
                        </span>
                      )}

                      <span className="ml-auto font-mono text-[9px] text-slate-500">
                        {isThreat && isCopied ? "Copied safely!" : ""}
                      </span>
                    </div>

                    {/* URL Display: Threat URLs click-to-copy safely; others click-to-jump */}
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
                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-1.5 border-t border-slate-800/80 pt-1.5">
                      <button
                        type="button"
                        onClick={() => jumpToLocation(item.file, item.line)}
                        className="inline-flex min-w-0 flex-1 items-center gap-1 truncate font-mono text-[10px] text-slate-400 hover:text-sky-300"
                        title={`Jump to ${item.file}:${item.line}`}
                      >
                        <FileCode className="h-3 w-3 shrink-0" />
                        <span className="truncate">
                          {item.file}:{item.line}
                        </span>
                        <span
                          title={getContextTooltip(item.context)}
                          className={`ml-1 shrink-0 rounded px-1 py-0.5 text-[8px] font-bold ${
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
                            className={`inline-flex items-center gap-0.5 rounded border px-1.5 py-0.5 font-mono text-[9px] transition ${
                              isThreat
                                ? "border-red-800/90 bg-red-950/60 text-red-200 hover:border-red-500 hover:bg-red-900/70"
                                : "border-slate-700 bg-slate-800 text-sky-300 hover:border-sky-500 hover:bg-slate-700"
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
                          className="inline-flex items-center gap-0.5 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] text-slate-300 hover:bg-slate-700"
                        >
                          {isCopied ? (
                            <Check className="h-2.5 w-2.5 text-emerald-400" />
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
                            className="inline-flex items-center gap-0.5 rounded border border-red-700 bg-red-950/90 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-red-200 hover:bg-red-900"
                          >
                            <Ban className="h-2.5 w-2.5" />
                            <span>Unblock</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => addWatchlistRule(targetRule)}
                            title={`Add "${targetRule}" to Watchlist`}
                            className="inline-flex items-center gap-0.5 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] text-red-300 hover:border-red-700 hover:bg-red-950/70"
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
                            className="inline-flex items-center gap-0.5 rounded border border-emerald-700 bg-emerald-950/90 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-emerald-200 hover:bg-emerald-900"
                          >
                            <ShieldCheck className="h-2.5 w-2.5" />
                            <span>Unallow</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => addWhitelistRule(targetRule)}
                            title={`Add "${targetRule}" to Whitelist`}
                            className="inline-flex items-center gap-0.5 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] text-emerald-300 hover:border-emerald-700 hover:bg-emerald-950/70"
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
                    className="mt-1 mb-2 w-full rounded-md border border-slate-700 bg-slate-800/90 px-3 py-1.5 font-mono text-[11px] font-semibold text-sky-300 transition hover:border-sky-500 hover:bg-slate-800 hover:text-sky-200"
                  >
                    Show {Math.min(PAGE_SIZE, visibleClassifiedUrls.length - visibleLimit)} more (
                    {visibleClassifiedUrls.length - visibleLimit} remaining)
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
              <div className="mb-2.5 rounded-md border border-sky-800/90 bg-sky-950/50 p-2 text-[11px] text-sky-100">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-mono font-bold text-sky-200">
                      Permission Audit: {activePermissionAudit.permission}
                    </div>
                    {activePermissionAudit.isImplicit && activePermissionAudit.implicitReason && (
                      <p className="mt-0.5 text-[10px] leading-snug text-amber-200">
                        {activePermissionAudit.implicitReason}
                      </p>
                    )}
                    {activePermissionAudit.includesDnrStatic && dnrSummary?.totalRules > 0 && (
                      <p className="mt-0.5 text-[10px] text-sky-300/90">
                        Also backed by {dnrSummary.totalRules} static DNR JSON rule(s).
                      </p>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={clearPermissionAudit}
                    className="shrink-0 rounded p-0.5 text-sky-300 hover:bg-sky-900/70 hover:text-white"
                    title="Dismiss Permission Audit banner"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>

                {activePermissionAudit.regexPattern && globalSearchOptions.scope !== "all" && (
                  <button
                    type="button"
                    onClick={() => auditPermission(activePermissionAudit.permission, "all")}
                    className="mt-1.5 rounded border border-sky-600 bg-sky-900/70 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-100 hover:bg-sky-800"
                  >
                    Search All Files (incl. Vendor)
                  </button>
                )}
              </div>
            )}

            <form onSubmit={handleGlobalSearchSubmit} className="mb-2.5 flex flex-col gap-1.5">
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  ref={globalSearchInputRef}
                  data-global-search="true"
                  type="text"
                  value={globalSearchQuery}
                  onChange={handleGlobalSearchInputChange}
                  placeholder="Search across package files (Ctrl+Shift+F)..."
                  className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pr-7 pl-8 font-mono text-xs text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500"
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
                    className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-slate-500 hover:text-slate-200"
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
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      globalSearchOptions.caseSensitive
                        ? "border-sky-500 bg-sky-600 text-white"
                        : "border-slate-700 bg-slate-800 text-slate-400 hover:text-slate-200"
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
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      globalSearchOptions.isRegex
                        ? "border-sky-500 bg-sky-600 text-white"
                        : "border-slate-700 bg-slate-800 text-slate-400 hover:text-slate-200"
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
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      globalSearchOptions.wholeWord
                        ? "border-sky-500 bg-sky-600 text-white"
                        : "border-slate-700 bg-slate-800 text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    \b
                  </button>
                </div>

                <div className="inline-flex overflow-hidden rounded border border-slate-700 bg-slate-950 font-mono text-[10px] font-semibold">
                  {[
                    ["all", "All"],
                    ["core", "Core"],
                    ["selected", "Selected"],
                  ].map(([scopeId, label]) => (
                    <button
                      key={scopeId}
                      type="button"
                      onClick={() => handleToggleSearchOption({ scope: scopeId })}
                      className={`px-2 py-0.5 transition ${
                        globalSearchOptions.scope === scopeId
                          ? "bg-sky-600 text-white"
                          : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </form>

            {globalSearchError && (
              <div className="mb-2.5 rounded-md border border-red-800 bg-red-950/70 p-2 font-mono text-[11px] text-red-200">
                {globalSearchError}
              </div>
            )}

            {isSearching && (
              <div className="mb-2.5 flex items-center gap-2 rounded-md border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-sky-300">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                <span>Searching cached package files...</span>
              </div>
            )}

            {!isSearching && !globalSearchError && !globalSearchResults && (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                Enter a literal string or regex to search across canonical file contents inside
                the Web Worker, or click any manifest permission pill above.
              </div>
            )}

            {!isSearching && globalSearchResults && (
              <div>
                <div className="mb-2 flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px] text-slate-400">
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
                      className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 hover:bg-slate-700 hover:text-white"
                    >
                      {allSearchGroupsCollapsed ? "Expand All" : "Collapse All"}
                    </button>
                  )}
                </div>

                {searchGroups.length === 0 ? (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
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
                    const hiddenStoredHits = group.hits.length - visibleHits.length;

                    return (
                      <div
                        key={group.file}
                        className="mb-2.5 overflow-hidden rounded-md border border-slate-800 bg-slate-900"
                      >
                        <button
                          type="button"
                          onClick={() => toggleSingleSearchGroup(group.file)}
                          className="flex w-full items-center justify-between gap-1.5 border-b border-slate-800 bg-slate-950/70 px-2 py-1.5 text-left hover:bg-slate-900"
                        >
                          {isCollapsed ? (
                            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                          ) : (
                            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                          )}
                          <span
                            className="min-w-0 flex-1 truncate font-mono text-[11px] font-semibold text-slate-200"
                            title={group.file}
                          >
                            {group.file}
                          </span>
                          {primaryCtx !== "UNKNOWN" && (
                            <span
                              title={getContextTooltip(primaryCtx)}
                              className={`shrink-0 rounded px-1 py-0.5 font-mono text-[9px] font-bold ${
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
                            className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-300"
                          >
                            {group.totalInFile}
                            {group.countCapped ? "+" : ""}
                          </span>
                        </button>

                        {!isCollapsed && (
                          <div className="divide-y divide-slate-800/70">
                            {group.hits.length === 0 ? (
                              <button
                                type="button"
                                onClick={() =>
                                  jumpToLocation(group.file, group.firstMatchLine || 1)
                                }
                                className="flex w-full items-center justify-between gap-2 px-2.5 py-2 text-left font-mono text-[11px] text-sky-300 hover:bg-sky-950/40"
                              >
                                <span>
                                  Open at L{group.firstMatchLine || 1} ({group.totalInFile}
                                  {group.countCapped ? "+" : ""} matches; preview cap reached)
                                </span>
                                <span className="text-[10px] text-slate-400">Jump &rarr;</span>
                              </button>
                            ) : (
                              <>
                                {visibleHits.map((hit, idx) => (
                                  <button
                                    key={`${group.file}:${hit.line}:${hit.column}:${idx}`}
                                    type="button"
                                    onClick={() => jumpToLocation(group.file, hit.line)}
                                    className="flex w-full items-start gap-2 px-2.5 py-1.5 text-left font-mono text-[11px] text-slate-300 transition hover:bg-sky-950/40"
                                  >
                                    <span className="w-10 shrink-0 text-[10px] font-semibold text-sky-400">
                                      L{hit.line}
                                    </span>
                                    <span className="min-w-0 flex-1 break-all text-[11px] leading-snug">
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
                                    onClick={() => expandAllHitsInFile(group.file)}
                                    className="w-full bg-slate-950/60 px-2.5 py-1.5 text-center font-mono text-[10px] font-semibold text-sky-400 hover:bg-slate-800 hover:text-sky-200"
                                  >
                                    Show {hiddenStoredHits} more in this file
                                  </button>
                                )}

                                {!collapseLongHits && group.totalInFile > group.hits.length && (
                                  <div className="bg-slate-950/50 px-2.5 py-1 text-center font-mono text-[10px] text-slate-500">
                                    Showing {group.hits.length} of {group.totalInFile}
                                    {group.countCapped ? "+" : ""} matches — open file and press Ctrl+F for all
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