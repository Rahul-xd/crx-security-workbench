import { useEffect, useMemo, useState } from "react";
import {
  X,
  Copy,
  Check,
  Download,
  FileArchive,
  FileText,
  RotateCcw,
  Sparkles,
  Layers,
  Info,
} from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";
import {
  GEMINI_PROMPT_PRESETS,
  GEMINI_PROMPT_PRESET_LIST,
  buildExportZipBytes,
} from "../engine/xmlExporter.js";

const PREVIEW_CHAR_LIMIT = 60000;

const TOKEN_BUDGET_PRESETS = [
  { label: "60K", value: 60000 },
  { label: "120K", value: 120000 },
  { label: "200K", value: 200000 },
  { label: "Single File", value: 0 },
];

const BLOCKED_BACKGROUND_KEYS = new Set([
  "/",
  "[",
  "]",
  "ArrowUp",
  "ArrowDown",
  " ",
]);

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

function triggerBlobDownload(blob, fileName) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  // Delayed revocation prevents cancelled downloads over file:// on Chromebooks
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function formatCompactTokens(tokens) {
  const n = Number(tokens) || 0;
  if (n >= 1000) {
    const k = n / 1000;
    return k >= 100 ? `~${Math.round(k)}K` : `~${k.toFixed(1).replace(/\.0$/, "")}K`;
  }
  return `~${n}`;
}

function ExportModalContent({ onClose }) {
  const report = useWorkbenchStore((s) => s.report);
  const selectedPaths = useWorkbenchStore((s) => s.selectedPaths);
  const tokenStats = useWorkbenchStore((s) => s.tokenStats);
  const exportOptions = useWorkbenchStore((s) => s.exportOptions);
  const updateExportOptions = useWorkbenchStore((s) => s.updateExportOptions);
  const resetExportOptions = useWorkbenchStore((s) => s.resetExportOptions);
  const buildChunkedXmlBundle = useWorkbenchStore((s) => s.buildChunkedXmlBundle);

  const [activePartIndex, setActivePartIndex] = useState(0);
  const [copiedPartIdx, setCopiedPartIdx] = useState(null);
  const [exportError, setExportError] = useState(null);

  // Lazily build chunked XML bundle ONLY while modal is open
  const bundle = useMemo(() => {
    if (!report) return null;
    try {
      return buildChunkedXmlBundle();
    } catch {
      return null;
    }
  }, [report, selectedPaths, exportOptions, buildChunkedXmlBundle]);

  const parts = bundle?.parts ?? [];
  const safePartIndex =
    parts.length > 0 ? Math.min(activePartIndex, parts.length - 1) : 0;
  const activePart = parts[safePartIndex] ?? null;

  useEffect(() => {
    if (parts.length > 0 && activePartIndex >= parts.length) {
      setActivePartIndex(parts.length - 1);
    }
  }, [parts.length, activePartIndex]);

  useEffect(() => {
    setCopiedPartIdx(null);
    setExportError(null);
  }, [safePartIndex, exportOptions, selectedPaths]);

  // Capture-phase keyboard isolation: Esc closes modal; workbench shortcuts never leak to App.jsx
  useEffect(() => {
    const onKeyDownCapture = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        e.stopPropagation();
        return;
      }

      if (
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        (BLOCKED_BACKGROUND_KEYS.has(e.key) || e.code === "Space")
      ) {
        // Stop propagation so App.jsx never runs background shortcuts, while keeping native control behavior intact
        e.stopPropagation();
      }
    };

    window.addEventListener("keydown", onKeyDownCapture, true);
    return () => {
      window.removeEventListener("keydown", onKeyDownCapture, true);
    };
  }, [onClose]);

  const activePreset =
    GEMINI_PROMPT_PRESETS[exportOptions.promptPreset] ?? GEMINI_PROMPT_PRESETS.none;

  const isPreviewTruncated = Boolean(
    activePart && activePart.content.length > PREVIEW_CHAR_LIMIT
  );
  const previewText = activePart
    ? isPreviewTruncated
      ? activePart.content.slice(0, PREVIEW_CHAR_LIMIT)
      : activePart.content
    : "";

  const handleCopyActivePart = async () => {
    if (!activePart) return;
    setExportError(null);
    const ok = await copyTextSafe(activePart.content);
    if (ok) {
      setCopiedPartIdx(safePartIndex);
      setTimeout(() => setCopiedPartIdx(null), 1500);
    } else {
      setExportError("Clipboard copy failed. Use Download instead.");
    }
  };

  const handleDownloadActivePart = () => {
    if (!activePart) return;
    setExportError(null);
    const blob = new Blob([activePart.content], {
      type: "text/plain;charset=utf-8",
    });
    triggerBlobDownload(blob, activePart.fileName);
  };

  const handleDownloadAllZip = () => {
    if (!bundle || parts.length === 0) return;
    setExportError(null);
    try {
      const zipBytes = buildExportZipBytes(bundle.parts);
      const blob = new Blob([zipBytes], { type: "application/zip" });
      triggerBlobDownload(
        blob,
        `${bundle.baseFileName}_${parts.length}parts.zip`
      );
    } catch (err) {
      setExportError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleBackdropClick = (e) => {
    if (e.target === e.currentTarget) {
      onClose();
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="export-modal-title"
      onClick={handleBackdropClick}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-[1px]"
    >
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-xl border border-slate-700 bg-slate-900 text-slate-200 shadow-2xl">
        {/* Header */}
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-slate-800 bg-slate-950/70 px-4 py-3">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-sky-400" />
            <h2
              id="export-modal-title"
              className="text-sm font-bold tracking-tight text-slate-100"
            >
              Export Gemini XML Review Bundle
            </h2>
            {report?.metadata?.name && (
              <span className="max-w-[240px] truncate rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                {report.metadata.name} v{report.metadata.version}
              </span>
            )}
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
            title="Close Export Modal (Esc)"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Summary Strip */}
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-slate-800 bg-slate-900 px-4 py-2 text-xs">
          <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-slate-200">
            {tokenStats.selectedCount} selected{" "}
            {tokenStats.selectedCount === 1 ? "file" : "files"}
          </span>

          <span className="rounded border border-sky-800/80 bg-sky-950/70 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-200">
            {parts.length} {parts.length === 1 ? "part" : "parts"}
          </span>

          <span className="rounded border border-emerald-800/80 bg-emerald-950/60 px-2 py-0.5 font-mono text-[11px] text-emerald-200">
            Total: ~{(bundle?.totalApproxTokens ?? 0).toLocaleString()} tokens (
            {((bundle?.totalChars ?? 0) / 1024).toFixed(1)} KB)
          </span>

          {(bundle?.strippedB64Count ?? 0) > 0 && (
            <span className="inline-flex items-center gap-1 rounded border border-violet-700/80 bg-violet-950/70 px-2 py-0.5 font-mono text-[11px] text-violet-200">
              <Sparkles className="h-3 w-3" />
              <span>
                Stripped {bundle.strippedB64Count} media Base64{" "}
                {bundle.strippedB64Count === 1 ? "URI" : "URIs"}
              </span>
            </span>
          )}

          <div className="flex-1" />

          <button
            type="button"
            onClick={resetExportOptions}
            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-300 hover:bg-slate-700 hover:text-white"
            title="Reset chunk budget, prompt preset, and toggles to defaults"
          >
            <RotateCcw className="h-3 w-3" />
            <span>Reset Defaults</span>
          </button>
        </div>

        {/* Export Configuration Controls */}
        <div className="grid shrink-0 grid-cols-1 gap-3 border-b border-slate-800 bg-slate-950/40 px-4 py-3 text-xs md:grid-cols-2">
          {/* Left column: Token budget + checkboxes */}
          <div className="flex flex-col gap-2.5">
            <div>
              <div className="mb-1 text-[10px] font-bold tracking-wider text-slate-400 uppercase">
                Token Budget Per Part
              </div>
              <div className="flex flex-wrap gap-1.5">
                {TOKEN_BUDGET_PRESETS.map((preset) => {
                  const active = exportOptions.maxTokensPerChunk === preset.value;
                  return (
                    <button
                      key={preset.label}
                      type="button"
                      onClick={() =>
                        updateExportOptions({ maxTokensPerChunk: preset.value })
                      }
                      className={`rounded border px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
                        active
                          ? "border-sky-500 bg-sky-600 text-white"
                          : "border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700"
                      }`}
                    >
                      {preset.label}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-col gap-1.5 pt-0.5 text-[11px] text-slate-300">
              <label className="flex cursor-pointer items-center gap-2 select-none">
                <input
                  type="checkbox"
                  checked={Boolean(exportOptions.stripMediaB64)}
                  onChange={(e) =>
                    updateExportOptions({ stripMediaB64: e.target.checked })
                  }
                  className="h-3.5 w-3.5 accent-sky-500"
                />
                <span>Strip Media Base64 (img/font/audio/video)</span>
              </label>

              <label className="flex cursor-pointer items-center gap-2 select-none">
                <input
                  type="checkbox"
                  checked={Boolean(exportOptions.useCanonicalContent)}
                  onChange={(e) =>
                    updateExportOptions({
                      useCanonicalContent: e.target.checked,
                    })
                  }
                  className="h-3.5 w-3.5 accent-sky-500"
                />
                <span>Use Formatted / Deobfuscated Code (canonical line numbers)</span>
              </label>

              <label className="flex cursor-pointer items-center gap-2 select-none">
                <input
                  type="checkbox"
                  checked={Boolean(exportOptions.includeInfoFlows)}
                  onChange={(e) =>
                    updateExportOptions({
                      includeInfoFlows: e.target.checked,
                    })
                  }
                  className="h-3.5 w-3.5 accent-sky-500"
                />
                <span>Include INFO Cross-Context Flows (capped at 40)</span>
              </label>
            </div>
          </div>

          {/* Right column: Gemini Prompt Preset selector */}
          <div className="flex flex-col">
            <label
              htmlFor="export-prompt-preset"
              className="mb-1 text-[10px] font-bold tracking-wider text-slate-400 uppercase"
            >
              Gemini Prompt Preset
            </label>
            <select
              id="export-prompt-preset"
              value={exportOptions.promptPreset}
              onChange={(e) =>
                updateExportOptions({ promptPreset: e.target.value })
              }
              className="w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 outline-none focus:border-sky-500"
            >
              {GEMINI_PROMPT_PRESET_LIST.map((preset) => (
                <option key={preset.id} value={preset.id}>
                  {preset.label}
                </option>
              ))}
            </select>
            <p className="mt-1.5 text-[11px] leading-snug text-slate-400">
              {activePreset.description}
            </p>
          </div>
        </div>

        {/* Multi-Part Tabs */}
        {parts.length > 1 && (
          <div className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-slate-800 bg-slate-950/60 px-4 py-1.5">
            {parts.map((part, idx) => {
              const active = idx === safePartIndex;
              return (
                <button
                  key={part.index}
                  type="button"
                  onClick={() => setActivePartIndex(idx)}
                  className={`shrink-0 rounded-md border px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
                    active
                      ? "border-sky-500 bg-sky-950 text-sky-200"
                      : "border-slate-800 bg-slate-900 text-slate-400 hover:border-slate-700 hover:text-slate-200"
                  }`}
                >
                  Part {part.index} · {formatCompactTokens(part.approxTokens)} tok
                </button>
              );
            })}
          </div>
        )}

        {/* Included Files Strip for Active Part */}
        {activePart && (
          <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-slate-800 bg-slate-900/90 px-4 py-1.5 text-[10px]">
            <span className="font-mono font-bold text-slate-400 uppercase">
              {parts.length > 1 ? `Part ${activePart.index} Files` : "Bundle Files"} (
              {activePart.filePaths.length}):
            </span>
            {activePart.filePaths.length === 0 ? (
              <span className="font-mono text-slate-500">
                Preamble / Metadata only (no source files fit in this part)
              </span>
            ) : (
              <div className="flex max-h-14 flex-wrap gap-1 overflow-y-auto">
                {activePart.filePaths.map((p) => (
                  <span
                    key={p}
                    className="rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                  >
                    {p}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Preview Truncation Banner */}
        {isPreviewTruncated && activePart && (
          <div className="flex shrink-0 items-center gap-2 border-b border-amber-900/70 bg-amber-950/40 px-4 py-1.5 text-[11px] text-amber-200">
            <Info className="h-3.5 w-3.5 shrink-0 text-amber-400" />
            <span>
              Preview truncated at {PREVIEW_CHAR_LIMIT.toLocaleString()} of{" "}
              {activePart.chars.toLocaleString()} characters for smooth scrolling.{" "}
              <strong>Copy and Download always export 100% of this part.</strong>
            </span>
          </div>
        )}

        {/* Error Notice */}
        {exportError && (
          <div className="shrink-0 border-b border-red-900/80 bg-red-950/70 px-4 py-1.5 font-mono text-[11px] text-red-200">
            {exportError}
          </div>
        )}

        {/* Scrollable Safe XML Preview */}
        <div className="min-h-[200px] flex-1 overflow-auto bg-slate-950 p-4">
          {!activePart ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No text files are currently selected for export.
            </div>
          ) : (
            <pre className="m-0 font-mono text-[11px] leading-relaxed whitespace-pre text-slate-300">
              {previewText}
            </pre>
          )}
        </div>

        {/* Footer Actions */}
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-slate-800 bg-slate-900 px-4 py-3">
          <span className="font-mono text-[11px] text-slate-400">
            {activePart ? activePart.fileName : "Select files in Package Explorer"}
          </span>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!activePart}
              onClick={handleCopyActivePart}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {copiedPartIdx === safePartIndex ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              <span>
                {copiedPartIdx === safePartIndex
                  ? parts.length > 1
                    ? `Copied Part ${activePart?.index}`
                    : "Copied XML"
                  : parts.length > 1
                    ? `Copy Part ${activePart?.index}`
                    : "Copy XML"}
              </span>
            </button>

            {parts.length > 1 ? (
              <>
                <button
                  type="button"
                  disabled={!activePart}
                  onClick={handleDownloadActivePart}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <FileText className="h-3.5 w-3.5 text-sky-400" />
                  <span>Download Part {activePart?.index} (.txt)</span>
                </button>

                <button
                  type="button"
                  disabled={!bundle || parts.length === 0}
                  onClick={handleDownloadAllZip}
                  className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <FileArchive className="h-3.5 w-3.5" />
                  <span>Download All ({parts.length} parts .zip)</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                disabled={!activePart}
                onClick={handleDownloadActivePart}
                className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Download XML (.txt)</span>
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function ExportModal({ isOpen, onClose }) {
  if (!isOpen) return null;
  return <ExportModalContent onClose={onClose} />;
}