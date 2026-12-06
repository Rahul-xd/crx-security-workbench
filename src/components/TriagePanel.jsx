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
  ListChecks,
  Filter,
} from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";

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

function HopButton({ roleLabel, endpoint, onJump }) {
  return (
    <button
      type="button"
      onClick={() => onJump(endpoint.file, endpoint.line)}
      title={endpoint.snippet || `${endpoint.file}:${endpoint.line}`}
      className="mt-1.5 flex w-full items-center gap-2 rounded border border-slate-700/80 bg-slate-950/90 px-2 py-1.5 text-left font-mono text-[11px] text-slate-200 transition hover:border-sky-500 hover:bg-sky-950/50"
    >
      <span className="w-9 shrink-0 text-[9px] font-bold tracking-wide text-slate-400">
        {roleLabel}
      </span>
      <span className="min-w-0 flex-1 truncate">
        {endpoint.file}:{endpoint.line}{" "}
        <span className="text-slate-400">({endpoint.api})</span>
      </span>
      <span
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

  const setRightTab = useWorkbenchStore((s) => s.setRightTab);
  const toggleFlowsThisFileOnly = useWorkbenchStore((s) => s.toggleFlowsThisFileOnly);
  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);
  const setGlobalSearchQuery = useWorkbenchStore((s) => s.setGlobalSearchQuery);
  const setGlobalSearchOptions = useWorkbenchStore((s) => s.setGlobalSearchOptions);
  const runGlobalSearch = useWorkbenchStore((s) => s.runGlobalSearch);
  const clearGlobalSearch = useWorkbenchStore((s) => s.clearGlobalSearch);

  const [riskFilter, setRiskFilter] = useState("ALL");
  const [findingSevFilter, setFindingSevFilter] = useState("ALL");
  const [urlFilter, setUrlFilter] = useState("");
  const [entrypointsOpen, setEntrypointsOpen] = useState(false);

  const globalSearchInputRef = useRef(null);
  const searchDebounceRef = useRef(null);

  const meta = report?.metadata ?? null;
  const flows = report?.flows ?? [];
  const findings = report?.findings ?? [];
  const urls = report?.urls ?? [];
  const cssUrls = report?.cssUrls ?? [];
  const dnrSummary = meta?.dnrSummary ?? null;
  const manifestEntrypoints = meta?.manifestEntrypoints ?? [];

  useEffect(() => {
    return () => {
      if (searchDebounceRef.current !== null) {
        clearTimeout(searchDebounceRef.current);
      }
    };
  }, []);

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
    return count;
  }, [flows, activePath]);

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

  const filteredUrls = useMemo(() => {
    const q = urlFilter.trim().toLowerCase();
    if (!q) return urls;
    return urls.filter(
      (u) => u.url.toLowerCase().includes(q) || u.file.toLowerCase().includes(q)
    );
  }, [urls, urlFilter]);

  const filteredCssUrls = useMemo(() => {
    const q = urlFilter.trim().toLowerCase();
    if (!q) return cssUrls;
    return cssUrls.filter(
      (u) => u.url.toLowerCase().includes(q) || u.file.toLowerCase().includes(q)
    );
  }, [cssUrls, urlFilter]);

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
  const hostPermissions = meta?.hostPermissions ?? [];
  const totalUrlCount = urls.length + cssUrls.length;

  const dnrHasCritical = Boolean(dnrSummary && dnrSummary.securityHeaderStrips > 0);
  const dnrHasHigh = Boolean(
    dnrSummary && (dnrSummary.authHeaderTampers > 0 || dnrSummary.redirects > 0)
  );

  const handleDnrSummaryClick = () => {
    const firstRuleset = dnrSummary?.rulesets?.find((r) => r.status === "parsed")?.path
      || meta?.dnrRulePaths?.[0];
    if (firstRuleset) {
      jumpToLocation(firstRuleset, 1);
    } else {
      setRightTab("findings");
    }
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

  return (
    <aside className="flex min-h-0 flex-col bg-slate-900/90">
      {/* Compact Manifest Surface + DNR + Entrypoints Cross-Check */}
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

          <div className="flex max-h-20 flex-wrap gap-1 overflow-y-auto">
            {permissions.length === 0 &&
              hostPermissions.length === 0 &&
              (!dnrSummary || dnrSummary.totalRulesets === 0) && (
                <span className="font-mono text-[10px] text-slate-500">
                  No declared permissions
                </span>
              )}

            {permissions.map((perm) => {
              const isSensitive = SENSITIVE_PERMS.has(perm);
              return (
                <span
                  key={`perm-${perm}`}
                  className={
                    isSensitive
                      ? "rounded border border-orange-700/80 bg-orange-950/80 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-orange-200"
                      : "rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                  }
                >
                  {perm}
                </span>
              );
            })}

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
          <Globe className="h-3 w-3 shrink-0" />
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
            Search{globalSearchResults ? ` (${globalSearchResults.totalMatches})` : ""}
          </span>
        </button>
      </div>

      {/* Tab Body */}
      <div className="min-h-0 flex-1 overflow-auto p-2.5">
        {rightTab === "flows" && (
          <div>
            {flows.length > 0 && (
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
                  title="Show only cross-context flows where the active file is sender or receiver"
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

            {filteredFlows.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                {flows.length === 0
                  ? "No cross-context flows linked across extension files."
                  : flowsThisFileOnly
                    ? `No flows match "${riskFilter}" for ${activePath}.`
                    : `No flows with risk "${riskFilter}".`}
              </div>
            ) : (
              filteredFlows.map((flow) => (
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
              ))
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
              filteredFindings.map((item) => (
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
                      className={`shrink-0 rounded px-1.5 py-0.5 text-[9px] font-bold ${
                        CTX_PILL[item.context] || CTX_PILL.UNKNOWN
                      }`}
                    >
                      {item.context}
                    </span>
                  </button>
                </article>
              ))
            )}
          </div>
        )}

        {rightTab === "urls" && (
          <div>
            {totalUrlCount > 0 && (
              <div className="relative mb-2.5">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={urlFilter}
                  onChange={(e) => setUrlFilter(e.target.value)}
                  placeholder="Filter extracted URLs or files..."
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
            )}

            {filteredUrls.length === 0 && filteredCssUrls.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                {totalUrlCount === 0
                  ? "No external HTTP(S) or WebSocket URLs extracted."
                  : `No URLs match "${urlFilter}".`}
              </div>
            ) : (
              <>
                {filteredUrls.length > 0 && (
                  <div className="mb-3">
                    <div className="mb-1.5 font-mono text-[10px] font-bold tracking-wider text-slate-400 uppercase">
                      Script &amp; Code URLs ({filteredUrls.length})
                    </div>
                    {filteredUrls.map((item, idx) => (
                      <button
                        key={`js-${item.file}:${item.line}:${idx}`}
                        type="button"
                        onClick={() => jumpToLocation(item.file, item.line)}
                        className="mb-2 block w-full rounded-md border border-slate-800 bg-slate-900 p-2 text-left transition hover:border-sky-500 hover:bg-slate-800/80"
                      >
                        <div className="font-mono text-[11px] break-all text-sky-300">
                          {item.url}
                        </div>
                        <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[10px] text-slate-400">
                          <span className="truncate">
                            {item.file}:{item.line}
                          </span>
                          <span
                            className={`shrink-0 rounded px-1 py-0.5 text-[9px] font-bold ${
                              CTX_PILL[item.context] || CTX_PILL.UNKNOWN
                            }`}
                          >
                            {item.context}
                          </span>
                        </div>
                      </button>
                    ))}
                  </div>
                )}

                {filteredCssUrls.length > 0 && (
                  <div>
                    <div className="mb-1.5 font-mono text-[10px] font-bold tracking-wider text-cyan-400 uppercase">
                      CSS-Sourced External URLs ({filteredCssUrls.length})
                    </div>
                    {filteredCssUrls.map((item, idx) => (
                      <button
                        key={`css-${item.file}:${item.line}:${idx}`}
                        type="button"
                        onClick={() => jumpToLocation(item.file, item.line)}
                        className="mb-2 block w-full rounded-md border border-cyan-950/90 bg-slate-900 p-2 text-left transition hover:border-cyan-500 hover:bg-slate-800/80"
                      >
                        <div className="font-mono text-[11px] break-all text-cyan-300">
                          {item.url}
                        </div>
                        <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[10px] text-slate-400">
                          <span className="truncate">
                            {item.file}:{item.line}
                          </span>
                          <span className="shrink-0 rounded border border-cyan-800 bg-cyan-950 px-1 py-0.5 text-[9px] font-bold text-cyan-200">
                            CSS
                          </span>
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {rightTab === "search" && (
          <div>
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
                the Web Worker.
              </div>
            )}

            {!isSearching && globalSearchResults && (
              <div>
                <div className="mb-2 flex flex-wrap items-center justify-between gap-1 font-mono text-[10px] text-slate-400">
                  <span>
                    {globalSearchResults.totalMatches}
                    {globalSearchResults.truncated ? "+" : ""} match
                    {globalSearchResults.totalMatches === 1 ? "" : "es"} in{" "}
                    {globalSearchResults.matchedFileCount} file
                    {globalSearchResults.matchedFileCount === 1 ? "" : "s"} (
                    {globalSearchResults.scannedFileCount} scanned ·{" "}
                    {globalSearchResults.durationMs}ms)
                  </span>
                  {globalSearchResults.truncated && (
                    <span className="rounded border border-amber-700/80 bg-amber-950/80 px-1.5 py-0.5 font-bold text-amber-200">
                      500 match cap
                    </span>
                  )}
                </div>

                {globalSearchResults.groups.length === 0 ? (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                    No matches for &ldquo;{globalSearchResults.query}&rdquo;.
                  </div>
                ) : (
                  globalSearchResults.groups.map((group) => {
                    const primaryCtx = group.contexts?.[0] ?? "UNKNOWN";
                    return (
                      <div
                        key={group.file}
                        className="mb-2.5 overflow-hidden rounded-md border border-slate-800 bg-slate-900"
                      >
                        <div className="flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-950/70 px-2.5 py-1.5">
                          <span
                            className="min-w-0 flex-1 truncate font-mono text-[11px] font-semibold text-slate-200"
                            title={group.file}
                          >
                            {group.file}
                          </span>
                          {primaryCtx !== "UNKNOWN" && (
                            <span
                              className={`shrink-0 rounded px-1 py-0.5 font-mono text-[9px] font-bold ${
                                CTX_PILL[primaryCtx] || CTX_PILL.UNKNOWN
                              }`}
                            >
                              {primaryCtx}
                            </span>
                          )}
                          <span className="shrink-0 font-mono text-[10px] text-slate-400">
                            {group.hits.length}
                            {group.truncatedInFile ? "+" : ""}
                          </span>
                        </div>

                        <div className="divide-y divide-slate-800/70">
                          {group.hits.map((hit, idx) => (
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
                        </div>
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