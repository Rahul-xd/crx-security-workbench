import { useCallback, useEffect, useRef, useState } from "react";
import { Upload, Shield, X, RefreshCw } from "lucide-react";
import { useWorkbenchStore } from "./store/useWorkbenchStore.js";
import { terminateAnalysisWorker } from "./worker/workerClient.js";
import TopBar from "./components/TopBar.jsx";
import PackageExplorer from "./components/PackageExplorer.jsx";
import CodeViewer from "./components/CodeViewer.jsx";
import TriagePanel from "./components/TriagePanel.jsx";

export default function App() {
  const report = useWorkbenchStore((s) => s.report);
  const isAnalyzing = useWorkbenchStore((s) => s.isAnalyzing);
  const progress = useWorkbenchStore((s) => s.progress);
  const error = useWorkbenchStore((s) => s.error);
  const analyzeFile = useWorkbenchStore((s) => s.analyzeFile);
  const clearError = useWorkbenchStore((s) => s.clearError);

  const fileInputRef = useRef(null);
  const dragDepthRef = useRef(0);
  const [isDragging, setIsDragging] = useState(false);

  const openFilePicker = useCallback(() => {
    if (fileInputRef.current) {
      fileInputRef.current.click();
    }
  }, []);

  const handleFileSelected = useCallback(
    (event) => {
      const file = event.target.files?.[0];
      if (file) {
        analyzeFile(file);
      }
      event.target.value = "";
    },
    [analyzeFile]
  );

  // Clean up Web Worker on unmount
  useEffect(() => {
    return () => {
      terminateAnalysisWorker();
    };
  }, []);

  // Global drag-and-drop listeners
  useEffect(() => {
    const onDragEnter = (e) => {
      e.preventDefault();
      dragDepthRef.current += 1;
      setIsDragging(true);
    };

    const onDragOver = (e) => {
      e.preventDefault();
    };

    const onDragLeave = (e) => {
      e.preventDefault();
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) {
        setIsDragging(false);
      }
    };

    const onDrop = (e) => {
      e.preventDefault();
      dragDepthRef.current = 0;
      setIsDragging(false);
      const file = e.dataTransfer?.files?.[0];
      if (file) {
        analyzeFile(file);
      }
    };

    window.addEventListener("dragenter", onDragEnter);
    window.addEventListener("dragover", onDragOver);
    window.addEventListener("dragleave", onDragLeave);
    window.addEventListener("drop", onDrop);

    return () => {
      window.removeEventListener("dragenter", onDragEnter);
      window.removeEventListener("dragover", onDragOver);
      window.removeEventListener("dragleave", onDragLeave);
      window.removeEventListener("drop", onDrop);
    };
  }, [analyzeFile]);

  const progressPercent = Math.min(100, Math.max(0, progress?.percent ?? 0));

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-slate-950 text-slate-200">
      <input
        ref={fileInputRef}
        type="file"
        accept=".crx,.zip"
        className="hidden"
        onChange={handleFileSelected}
      />

      {isDragging && (
        <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center border-4 border-dashed border-sky-400 bg-slate-950/90">
          <div className="flex flex-col items-center gap-3 text-center">
            <Upload className="h-10 w-10 text-sky-400" />
            <p className="text-lg font-semibold text-sky-200">
              Drop .CRX or .ZIP package to analyze locally
            </p>
            <p className="text-xs text-slate-400">
              Zero uploads — unpacking, AST scanning, and XML bundling stay inside browser RAM
            </p>
          </div>
        </div>
      )}

      <TopBar onOpenFilePicker={openFilePicker} />

      {isAnalyzing && (
        <div className="shrink-0 border-b border-slate-800 bg-slate-900 px-4 py-1.5">
          <div className="mb-1 flex items-center justify-between text-xs text-sky-300">
            <span className="flex items-center gap-2 font-medium">
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              <span>{progress?.detail || "Analyzing package..."}</span>
            </span>
            <span className="font-mono text-[11px] text-slate-400">
              {progressPercent}%
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full bg-sky-500 transition-all duration-150"
              style={{ width: `${progressPercent}%` }}
            />
          </div>
        </div>
      )}

      {error && (
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-red-900/80 bg-red-950/80 px-4 py-2 text-xs text-red-200">
          <span className="font-mono break-all">{error}</span>
          <button
            type="button"
            onClick={clearError}
            className="shrink-0 rounded p-1 text-red-300 hover:bg-red-900/60 hover:text-white"
            title="Dismiss error"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {!report ? (
        <main className="flex flex-1 items-center justify-center p-6">
          <div
            role="button"
            tabIndex={0}
            onClick={openFilePicker}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                openFilePicker();
              }
            }}
            className="flex w-full max-w-xl cursor-pointer flex-col items-center gap-4 rounded-xl border-2 border-dashed border-slate-700 bg-slate-900/60 px-8 py-12 text-center transition hover:border-sky-500 hover:bg-slate-900"
          >
            <div className="flex h-14 w-14 items-center justify-center rounded-full border border-sky-500/30 bg-sky-500/10 text-sky-400">
              <Shield className="h-7 w-7" />
            </div>
            <div>
              <h1 className="text-base font-semibold text-slate-100">
                Drop a Chrome Extension (.crx or .zip) to begin audit
              </h1>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                100% client-side CRX3/CRX2 unpacking, execution context tagging, Acorn AST sink
                &amp; cross-context bridge tracing, binary/WASM inventory, and Gemini XML bundling.
              </p>
            </div>
            <button
              type="button"
              disabled={isAnalyzing}
              onClick={(e) => {
                e.stopPropagation();
                openFilePicker();
              }}
              className="mt-1 inline-flex items-center gap-2 rounded-md bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>{isAnalyzing ? "Analyzing..." : "Select .CRX / .ZIP Package"}</span>
            </button>
          </div>
        </main>
      ) : (
        <main className="grid min-h-0 flex-1 grid-cols-[290px_minmax(360px,1fr)_380px] overflow-hidden">
          <PackageExplorer />
          <CodeViewer />
          <TriagePanel />
        </main>
      )}
    </div>
  );
}