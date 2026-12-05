
import { useMemo, useState } from "react";
import { Shield, TriangleAlert, Globe, Search, Lock } from "lucide-react";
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

export default function TriagePanel() {
  const report = useWorkbenchStore((s) => s.report);
  const rightTab = useWorkbenchStore((s) => s.rightTab);
  const setRightTab = useWorkbenchStore((s) => s.setRightTab);
  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);

  const [riskFilter, setRiskFilter] = useState("ALL");
  const [urlFilter, setUrlFilter] = useState("");

  const meta = report?.metadata ?? null;
  const flows = report?.flows ?? [];
  const findings = report?.findings ?? [];
  const urls = report?.urls ?? [];

  const filteredFlows = useMemo(() => {
    if (riskFilter === "ALL") return flows;
    return flows.filter((f) => f.risk === riskFilter);
  }, [flows, riskFilter]);

  const filteredUrls = useMemo(() => {
    const q = urlFilter.trim().toLowerCase();
    if (!q) return urls;
    return urls.filter(
      (u) =>
        u.url.toLowerCase().includes(q) ||
        u.file.toLowerCase().includes(q)
    );
  }, [urls, urlFilter]);

  const permissions = meta?.permissions ?? [];
  const hostPermissions = meta?.hostPermissions ?? [];

  return (
    <aside className="flex min-h-0 flex-col bg-slate-900/90">
      {/* Compact Manifest Permissions Summary */}
      {meta && (
        <div className="shrink-0 border-b border-slate-800 bg-slate-950/70 px-3 py-2">
          <div className="mb-1.5 flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-[10px] font-bold tracking-wider text-slate-400 uppercase">
              <Lock className="h-3 w-3 text-sky-400" />
              <span>Manifest Surface</span>
            </span>
            <button
              type="button"
              onClick={() => jumpToLocation("manifest.json", 1)}
              className="font-mono text-[10px] text-sky-400 hover:underline"
            >
              manifest.json
            </button>
          </div>

          <div className="flex max-h-20 flex-wrap gap-1 overflow-y-auto">
            {permissions.length === 0 && hostPermissions.length === 0 && (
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

            {(meta.dnrRulePaths?.length ?? 0) > 0 && (
              <span className="rounded border border-amber-700/80 bg-amber-950/80 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-200">
                DNR rules ({meta.dnrRulePaths.length})
              </span>
            )}
          </div>
        </div>
      )}

      {/* Inspector Tabs */}
      <div className="grid shrink-0 grid-cols-3 border-b border-slate-800 bg-slate-950/50">
        <button
          type="button"
          onClick={() => setRightTab("flows")}
          className={`flex items-center justify-center gap-1.5 border-b-2 px-2 py-2 text-[11px] font-bold tracking-wide uppercase transition ${
            rightTab === "flows"
              ? "border-sky-400 bg-sky-500/10 text-sky-300"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Shield className="h-3.5 w-3.5" />
          <span>Flows ({flows.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("findings")}
          className={`flex items-center justify-center gap-1.5 border-b-2 px-2 py-2 text-[11px] font-bold tracking-wide uppercase transition ${
            rightTab === "findings"
              ? "border-sky-400 bg-sky-500/10 text-sky-300"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <TriangleAlert className="h-3.5 w-3.5" />
          <span>Findings ({findings.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setRightTab("urls")}
          className={`flex items-center justify-center gap-1.5 border-b-2 px-2 py-2 text-[11px] font-bold tracking-wide uppercase transition ${
            rightTab === "urls"
              ? "border-sky-400 bg-sky-500/10 text-sky-300"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Globe className="h-3.5 w-3.5" />
          <span>URLs ({urls.length})</span>
        </button>
      </div>

      {/* Tab Body */}
      <div className="min-h-0 flex-1 overflow-auto p-2.5">
        {rightTab === "flows" && (
          <div>
            {flows.length > 0 && (
              <div className="mb-2.5 flex flex-wrap gap-1">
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
            )}

            {filteredFlows.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                {flows.length === 0
                  ? "No cross-context flows linked across extension files."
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
            {findings.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                No static security or policy findings triggered.
              </div>
            ) : (
              findings.map((item) => (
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
            {urls.length > 0 && (
              <div className="relative mb-2.5">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={urlFilter}
                  onChange={(e) => setUrlFilter(e.target.value)}
                  placeholder="Filter extracted URLs or files..."
                  className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 text-xs text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500"
                />
              </div>
            )}

            {filteredUrls.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                {urls.length === 0
                  ? "No external HTTP(S) or WebSocket URLs extracted."
                  : `No URLs match "${urlFilter}".`}
              </div>
            ) : (
              filteredUrls.map((item, idx) => (
                <button
                  key={`${item.file}:${item.line}:${idx}`}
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
              ))
            )}
          </div>
        )}
      </div>
    </aside>
  );
}