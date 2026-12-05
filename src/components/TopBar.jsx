import { useState } from "react";
import { Shield, Upload, Copy, Check, Download, Cpu } from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";

async function copyTextSafe(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall back to execCommand when clipboard API is blocked on file://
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

export default function TopBar({ onOpenFilePicker }) {
  const report = useWorkbenchStore((s) => s.report);
  const runtime = useWorkbenchStore((s) => s.runtime);
  const isAnalyzing = useWorkbenchStore((s) => s.isAnalyzing);
  const tokenStats = useWorkbenchStore((s) => s.tokenStats);
  const buildXmlBundle = useWorkbenchStore((s) => s.buildXmlBundle);

  const [copiedSha, setCopiedSha] = useState(false);
  const [copiedXml, setCopiedXml] = useState(false);

  const meta = report?.metadata ?? null;
  const stats = report?.stats ?? null;
  const shortSha = meta?.sha256 ? meta.sha256.slice(0, 12) : "";

  const handleCopySha = async () => {
    if (!meta?.sha256) return;
    const ok = await copyTextSafe(meta.sha256);
    if (ok) {
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1400);
    }
  };

  const handleCopyXml = async () => {
    if (!report || tokenStats.selectedCount === 0) return;
    const xml = buildXmlBundle();
    const ok = await copyTextSafe(xml);
    if (ok) {
      setCopiedXml(true);
      setTimeout(() => setCopiedXml(false), 1500);
    }
  };

  const handleDownloadXml = () => {
    if (!report || tokenStats.selectedCount === 0) return;
    const xml = buildXmlBundle();
    const blob = new Blob([xml], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);

    const safeName = String(meta?.name ?? "extension")
      .replace(/[^A-Za-z0-9_-]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 48) || "extension";
    const safeVersion = String(meta?.version ?? "0.0.0").replace(/[^A-Za-z0-9._-]+/g, "_");

    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${safeName}_v${safeVersion}_gemini_bundle.txt`;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const tokenHigh = tokenStats.approxTokens > 200000;
  const canExport = Boolean(report) && !isAnalyzing && tokenStats.selectedCount > 0;

  return (
    <header className="flex shrink-0 flex-wrap items-center gap-2 border-b border-slate-800 bg-slate-900 px-3 py-2">
      <div className="mr-1 flex items-center gap-2">
        <Shield className="h-4 w-4 text-sky-400" />
        <span className="text-sm font-bold tracking-tight text-slate-100">
          CRX Workbench
        </span>
        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
          v0.1
        </span>
      </div>

      <button
        type="button"
        disabled={isAnalyzing}
        onClick={onOpenFilePicker}
        className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <Upload className="h-3.5 w-3.5" />
        <span>Open .CRX / .ZIP</span>
      </button>

      {meta ? (
        <div className="flex min-w-0 items-center gap-2 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 py-1 text-xs">
          <span
            className="max-w-[210px] truncate font-semibold text-slate-100"
            title={
              meta.rawName && meta.rawName !== meta.name
                ? `${meta.name} (raw: ${meta.rawName})`
                : meta.name
            }
          >
            {meta.name}
          </span>
          <span className="font-mono text-[11px] text-slate-400">
            v{meta.version}
          </span>
          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-300">
            MV{meta.manifestVersion ?? "?"}
          </span>
          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
            {meta.format}
          </span>

          {shortSha && (
            <button
              type="button"
              onClick={handleCopySha}
              title={`Click to copy full SHA-256: ${meta.sha256}`}
              className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 hover:bg-slate-700 hover:text-white"
            >
              <span>sha256:{shortSha}</span>
              {copiedSha ? (
                <Check className="h-3 w-3 text-emerald-400" />
              ) : (
                <Copy className="h-3 w-3 text-slate-400" />
              )}
            </button>
          )}

          <span
            title={
              runtime === "worker"
                ? `Parsed ${stats?.jsFilesParsed ?? 0} JS files in ${stats?.durationMs ?? 0}ms inside Web Worker`
                : `Parsed ${stats?.jsFilesParsed ?? 0} JS files in ${stats?.durationMs ?? 0}ms via main-thread fallback`
            }
            className={
              runtime === "worker"
                ? "inline-flex items-center gap-1 rounded border border-emerald-800/80 bg-emerald-950/70 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300"
                : "inline-flex items-center gap-1 rounded border border-amber-800/80 bg-amber-950/70 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300"
            }
          >
            <Cpu className="h-3 w-3" />
            <span>{runtime === "worker" ? "Worker" : "Fallback"}</span>
          </span>
        </div>
      ) : (
        <span className="font-mono text-xs text-slate-500">No package loaded</span>
      )}

      <div className="flex-1" />

      <div
        className={
          tokenHigh
            ? "rounded-md border border-amber-700/80 bg-amber-950/60 px-2.5 py-1 font-mono text-[11px] text-amber-200"
            : "rounded-md border border-blue-900/80 bg-blue-950/60 px-2.5 py-1 font-mono text-[11px] text-blue-200"
        }
        title="Estimated Gemini prompt size for currently checked text files plus XML headers"
      >
        Selected: {tokenStats.selectedCount} files (~{tokenStats.approxTokens.toLocaleString()} tokens)
      </div>

      <button
        type="button"
        disabled={!canExport}
        onClick={handleCopyXml}
        className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
      >
        {copiedXml ? (
          <Check className="h-3.5 w-3.5 text-emerald-400" />
        ) : (
          <Copy className="h-3.5 w-3.5" />
        )}
        <span>{copiedXml ? "Copied XML" : "Copy Gemini XML"}</span>
      </button>

      <button
        type="button"
        disabled={!canExport}
        onClick={handleDownloadXml}
        className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
      >
        <Download className="h-3.5 w-3.5" />
        <span>Download XML (.txt)</span>
      </button>
    </header>
  );
}