import { useEffect, useRef, useState } from "react";
import {
  Upload,
  FolderOpen,
  ChevronDown,
  Copy,
  Check,
  Download,
  Cpu,
  XCircle,
} from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";
import ExportModal from "./ExportModal.jsx";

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

function getTokenPillClasses(approxTokens, selectedCount) {
  if (selectedCount === 0) {
    return "rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-400";
  }
  if (approxTokens <= 80000) {
    return "rounded-md border border-emerald-800/80 bg-emerald-950/60 px-2.5 py-1 font-mono text-[11px] text-emerald-200";
  }
  if (approxTokens <= 180000) {
    return "rounded-md border border-amber-700/80 bg-amber-950/60 px-2.5 py-1 font-mono text-[11px] text-amber-200";
  }
  return "rounded-md border border-red-800/80 bg-red-950/70 px-2.5 py-1 font-mono text-[11px] text-red-200";
}

function CharlotteLogoMark() {
  return (
    <svg
      viewBox="0 0 64 64"
      className="h-5 w-5 shrink-0"
      aria-hidden="true"
    >
      <path
        d="M32 6L54 15V32.5C54 46 44.2 55 32 58.5C19.8 55 10 46 10 32.5V15L32 6Z"
        fill="#0284c7"
        fillOpacity="0.22"
        stroke="#38bdf8"
        strokeWidth="4"
        strokeLinejoin="round"
      />
      <path
        d="M41.2 24C39 21 35.8 19.4 32 19.4C25 19.4 20 24.7 20 32C20 39.3 25 44.6 32 44.6C35.9 44.6 39.1 42.9 41.3 39.9"
        fill="none"
        stroke="#f8fafc"
        strokeWidth="5"
        strokeLinecap="round"
      />
    </svg>
  );
}

export default function TopBar({ onOpenArchivePicker, onOpenFolderPicker }) {
  const report = useWorkbenchStore((s) => s.report);
  const runtime = useWorkbenchStore((s) => s.runtime);
  const isAnalyzing = useWorkbenchStore((s) => s.isAnalyzing);
  const tokenStats = useWorkbenchStore((s) => s.tokenStats);
  const closeCurrentPackage = useWorkbenchStore((s) => s.closeCurrentPackage);
  const buildChunkedXmlBundle = useWorkbenchStore((s) => s.buildChunkedXmlBundle);

  const [menuOpen, setMenuOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [copiedXml, setCopiedXml] = useState(false);
  const menuRef = useRef(null);

  const meta = report?.metadata ?? null;
  const stats = report?.stats ?? null;
  const shortSha = meta?.sha256 ? meta.sha256.slice(0, 12) : "";

  // Close export modal if package is closed or swapped
  useEffect(() => {
    setExportOpen(false);
  }, [report]);

  useEffect(() => {
    if (!menuOpen) return undefined;

    const onPointerDown = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setMenuOpen(false);
      }
    };
    const onKeyDown = (e) => {
      if (e.key === "Escape") setMenuOpen(false);
    };

    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [menuOpen]);

  const handleCopySha = async () => {
    if (!meta?.sha256) return;
    const ok = await copyTextSafe(meta.sha256);
    if (ok) {
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1400);
    }
  };

  const handleQuickCopyXml = async () => {
    if (!report || tokenStats.selectedCount === 0) return;
    const bundle = buildChunkedXmlBundle();
    if (!bundle || bundle.parts.length === 0) return;

    // If chunking splits into 2+ parts, open ExportModal for sequential copying
    if (bundle.parts.length > 1) {
      setExportOpen(true);
      return;
    }

    const ok = await copyTextSafe(bundle.parts[0].content);
    if (ok) {
      setCopiedXml(true);
      setTimeout(() => setCopiedXml(false), 1500);
    }
  };

  const canExport = Boolean(report) && !isAnalyzing && tokenStats.selectedCount > 0;
  const isFolder = meta?.format === "FOLDER";

  return (
    <>
      <header className="flex shrink-0 flex-wrap items-center gap-2 border-b border-slate-800 bg-slate-900 px-3 py-2">
        <div
          className="mr-1 flex items-center gap-2 select-none"
          title="Charlotte — CRX Security Workbench"
        >
          <CharlotteLogoMark />
          <span className="text-sm font-bold tracking-tight text-slate-100">
            Charlotte
          </span>
          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
            v0.3.0
          </span>
        </div>

        {/* Open Popover Menu */}
        <div ref={menuRef} className="relative">
          <button
            type="button"
            disabled={isAnalyzing}
            onClick={() => setMenuOpen((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Open</span>
            <ChevronDown className="h-3.5 w-3.5 opacity-80" />
          </button>

          {menuOpen && (
            <div className="absolute top-full left-0 z-40 mt-1.5 w-52 rounded-md border border-slate-700 bg-slate-900 py-1 shadow-xl">
              <button
                type="button"
                onClick={() => {
                  setMenuOpen(false);
                  onOpenArchivePicker();
                }}
                className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-slate-200 hover:bg-slate-800"
              >
                <Upload className="h-3.5 w-3.5 text-sky-400" />
                <span>Open .CRX / .ZIP</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setMenuOpen(false);
                  onOpenFolderPicker();
                }}
                className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-slate-200 hover:bg-slate-800"
              >
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
                <span>Open Unpacked Folder</span>
              </button>

              <div className="my-1 border-t border-slate-800" />

              <button
                type="button"
                disabled={!report}
                onClick={() => {
                  setMenuOpen(false);
                  setExportOpen(false);
                  closeCurrentPackage();
                }}
                className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-red-300 hover:bg-red-950/60 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <XCircle className="h-3.5 w-3.5" />
                <span>Close Extension</span>
              </button>
            </div>
          )}
        </div>

        {meta ? (
          <div className="flex min-w-0 items-center gap-2 rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 py-1 text-xs">
            <span
              className="max-w-[200px] truncate font-semibold text-slate-100"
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
            <span
              title={
                meta.strippedWrapperDir
                  ? `Stripped wrapper folder: ${meta.strippedWrapperDir}/`
                  : `Source format: ${meta.format}`
              }
              className={
                isFolder
                  ? "rounded border border-cyan-800/80 bg-cyan-950/80 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-200"
                  : "rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
              }
            >
              {meta.format}
            </span>

            {shortSha && (
              <button
                type="button"
                onClick={handleCopySha}
                title={`Click to copy full SHA-256${isFolder ? " folder fingerprint" : ""}: ${meta.sha256}`}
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
          className={getTokenPillClasses(
            tokenStats.approxTokens,
            tokenStats.selectedCount
          )}
          title="Estimated Gemini prompt budget (Green <= 80K, Amber <= 180K, Red > 180K tokens)"
        >
          Selected: {tokenStats.selectedCount} files (~
          {tokenStats.approxTokens.toLocaleString()} tokens)
        </div>

        <button
          type="button"
          disabled={!canExport}
          onClick={handleQuickCopyXml}
          title="Copies immediately if bundle fits in 1 part; opens Export Modal when split into multiple parts"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {copiedXml ? (
            <Check className="h-3.5 w-3.5 text-emerald-400" />
          ) : (
            <Copy className="h-3.5 w-3.5" />
          )}
          <span>{copiedXml ? "Copied XML" : "Copy XML"}</span>
        </button>

        <button
          type="button"
          disabled={!canExport}
          onClick={() => setExportOpen(true)}
          className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Download className="h-3.5 w-3.5" />
          <span>Export Bundle</span>
        </button>
      </header>

      <ExportModal isOpen={exportOpen} onClose={() => setExportOpen(false)} />
    </>
  );
}