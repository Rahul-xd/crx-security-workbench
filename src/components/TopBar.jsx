import { useEffect, useRef, useState } from "react";
import {
  Upload,
  FolderOpen,
  ChevronDown,
  Copy,
  Check,
  Download,
  XCircle,
  PanelLeft,
  PanelRight,
  Sun,
  Moon,
  Keyboard,
  Search,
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

function CharlotteLogoMark() {
  return (
    <svg
      viewBox="0 0 64 64"
      className="h-5 w-5 shrink-0 text-wb-text"
      aria-hidden="true"
    >
      <path
        d="M32 6L54 15V32.5C54 46 44.2 55 32 58.5C19.8 55 10 46 10 32.5V15L32 6Z"
        fill="var(--wb-accent)"
        fillOpacity="0.18"
        stroke="var(--wb-accent)"
        strokeWidth="4"
        strokeLinejoin="round"
      />
      <path
        d="M41.2 24C39 21 35.8 19.4 32 19.4C25 19.4 20 24.7 20 32C20 39.3 25 44.6 32 44.6C35.9 44.6 39.1 42.9 41.3 39.9"
        fill="none"
        stroke="currentColor"
        strokeWidth="5"
        strokeLinecap="round"
      />
    </svg>
  );
}

export default function TopBar({ onOpenArchivePicker, onOpenFolderPicker }) {
  const report = useWorkbenchStore((s) => s.report);
  const isAnalyzing = useWorkbenchStore((s) => s.isAnalyzing);
  const tokenStats = useWorkbenchStore((s) => s.tokenStats);
  const theme = useWorkbenchStore((s) => s.theme);
  const explorerCollapsed = useWorkbenchStore((s) => s.explorerCollapsed);
  const triageCollapsed = useWorkbenchStore((s) => s.triageCollapsed);
  const closeCurrentPackage = useWorkbenchStore((s) => s.closeCurrentPackage);
  const buildChunkedXmlBundle = useWorkbenchStore((s) => s.buildChunkedXmlBundle);
  const toggleTheme = useWorkbenchStore((s) => s.toggleTheme);
  const toggleExplorerCollapsed = useWorkbenchStore(
    (s) => s.toggleExplorerCollapsed
  );
  const toggleTriageCollapsed = useWorkbenchStore((s) => s.toggleTriageCollapsed);
  const toggleShortcutsModal = useWorkbenchStore((s) => s.toggleShortcutsModal);
  const openPalette = useWorkbenchStore((s) => s.openPalette);

  const [menuOpen, setMenuOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [copiedXml, setCopiedXml] = useState(false);
  const menuRef = useRef(null);

  const meta = report?.metadata ?? null;
  const canExport = Boolean(report) && !isAnalyzing && tokenStats.selectedCount > 0;

  // Close export modal if package is closed or swapped
  useEffect(() => {
    setExportOpen(false);
  }, [report]);

  // Listen for StatusBar token-pill click to open ExportModal
  useEffect(() => {
    const onOpenExport = () => {
      if (report && !isAnalyzing) {
        setExportOpen(true);
      }
    };
    window.addEventListener("charlotte:open-export", onOpenExport);
    return () => {
      window.removeEventListener("charlotte:open-export", onOpenExport);
    };
  }, [report, isAnalyzing]);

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

  const handleQuickCopyXml = async () => {
    if (!report || tokenStats.selectedCount === 0) return;
    const bundle = buildChunkedXmlBundle();
    if (!bundle || bundle.parts.length === 0) return;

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

  return (
    <>
      <header className="flex h-11 shrink-0 items-center gap-2 border-b border-wb-border bg-wb-chrome px-3">
        {/* Brand */}
        <div
          className="mr-1 flex shrink-0 items-center gap-2 select-none"
          title="Charlotte — CRX Security Workbench"
        >
          <CharlotteLogoMark />
          <span className="text-sm font-bold tracking-tight text-wb-text">
            Charlotte
          </span>
          <span className="wb-badge-neutral rounded px-1.5 py-0.5 font-mono text-[10px] leading-none">
            v0.4.0
          </span>
        </div>

        {/* Open Popover Menu */}
        <div ref={menuRef} className="relative shrink-0">
          <button
            type="button"
            disabled={isAnalyzing}
            onClick={() => setMenuOpen((prev) => !prev)}
            className="inline-flex h-7 items-center gap-1.5 rounded-md bg-wb-accent px-2.5 text-xs font-semibold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Open</span>
            <ChevronDown className="h-3.5 w-3.5 opacity-80" />
          </button>

          {menuOpen && (
            <div className="absolute top-full left-0 z-40 mt-1.5 w-52 rounded-md border border-wb-border bg-wb-elevated py-1 shadow-xl">
              <button
                type="button"
                onClick={() => {
                  setMenuOpen(false);
                  onOpenArchivePicker();
                }}
                className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-wb-text hover:bg-wb-surface"
              >
                <Upload className="h-3.5 w-3.5 text-wb-accent-text" />
                <span>Open .CRX / .ZIP</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setMenuOpen(false);
                  onOpenFolderPicker();
                }}
                className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-wb-text hover:bg-wb-surface"
              >
                <FolderOpen className="h-3.5 w-3.5 text-wb-accent-text" />
                <span>Open Unpacked Folder</span>
              </button>

              <div className="my-1 border-t border-wb-border-subtle" />

              <button
                type="button"
                disabled={!report}
                onClick={() => {
                  setMenuOpen(false);
                  setExportOpen(false);
                  closeCurrentPackage();
                }}
                className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs text-wb-danger-text hover:bg-wb-surface disabled:cursor-not-allowed disabled:opacity-40"
              >
                <XCircle className="h-3.5 w-3.5" />
                <span>Close Extension</span>
              </button>
            </div>
          )}
        </div>

        {/* Loaded Package Identity (compact; forensic pills live in StatusBar) */}
        {meta ? (
          <div className="flex min-w-0 items-center gap-2 rounded-md border border-wb-border-subtle bg-wb-panel/80 px-2.5 py-1 text-xs">
            <span
              className="max-w-[240px] truncate font-semibold text-wb-text"
              title={
                meta.rawName && meta.rawName !== meta.name
                  ? `${meta.name} (raw: ${meta.rawName})`
                  : meta.name
              }
            >
              {meta.name}
            </span>
            <span className="shrink-0 font-mono text-[11px] text-wb-text-secondary">
              v{meta.version}
            </span>
          </div>
        ) : (
          <span className="truncate font-mono text-xs text-wb-text-muted">
            No package loaded
          </span>
        )}

        {report && (
          <button
            type="button"
            onClick={() => openPalette("files")}
            title="Quick Open File (Ctrl+P / Ctrl+K) · Symbols (@ / Ctrl+Shift+O)"
            aria-label="Quick Open File or Symbol Outline"
            className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-wb-border bg-wb-panel px-2 text-xs text-wb-text-secondary transition-colors hover:border-wb-accent hover:bg-wb-surface hover:text-wb-text"
          >
            <Search className="h-3 w-3 text-wb-accent-text" />
            <span className="hidden sm:inline">Quick Open</span>
            <kbd className="rounded border border-wb-border bg-wb-base px-1 py-px font-mono text-[10px] font-semibold text-wb-text-muted">
              Ctrl+P
            </kbd>
          </button>
        )}

        <div className="flex-1" />

        {/* Pane Collapse Toggles + Theme + Shortcuts */}
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            onClick={toggleExplorerCollapsed}
            title={
              explorerCollapsed
                ? "Show Package Explorer (Ctrl+B)"
                : "Hide Package Explorer (Ctrl+B)"
            }
            aria-label={
              explorerCollapsed
                ? "Show Package Explorer"
                : "Hide Package Explorer"
            }
            aria-pressed={!explorerCollapsed}
            className={
              !explorerCollapsed
                ? "inline-flex h-7 w-7 items-center justify-center rounded-md border border-wb-border bg-wb-accent-soft text-wb-accent-text transition-colors hover:bg-wb-surface"
                : "inline-flex h-7 w-7 items-center justify-center rounded-md border border-transparent text-wb-text-secondary transition-colors hover:border-wb-border hover:bg-wb-surface hover:text-wb-text"
            }
          >
            <PanelLeft className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            onClick={toggleTriageCollapsed}
            title={
              triageCollapsed
                ? "Show Triage Panel (Ctrl+Alt+B)"
                : "Hide Triage Panel (Ctrl+Alt+B)"
            }
            aria-label={
              triageCollapsed ? "Show Triage Panel" : "Hide Triage Panel"
            }
            aria-pressed={!triageCollapsed}
            className={
              !triageCollapsed
                ? "inline-flex h-7 w-7 items-center justify-center rounded-md border border-wb-border bg-wb-accent-soft text-wb-accent-text transition-colors hover:bg-wb-surface"
                : "inline-flex h-7 w-7 items-center justify-center rounded-md border border-transparent text-wb-text-secondary transition-colors hover:border-wb-border hover:bg-wb-surface hover:text-wb-text"
            }
          >
            <PanelRight className="h-3.5 w-3.5" />
          </button>

          <div className="mx-1 h-4 w-px bg-wb-border" aria-hidden="true" />

          <button
            type="button"
            onClick={toggleTheme}
            title={
              theme === "dark"
                ? "Switch to Light Mode"
                : "Switch to Dark Mode"
            }
            aria-label={
              theme === "dark"
                ? "Switch to Light Mode"
                : "Switch to Dark Mode"
            }
            className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-transparent text-wb-text-secondary transition-colors hover:border-wb-border hover:bg-wb-surface hover:text-wb-text"
          >
            {theme === "dark" ? (
              <Sun className="h-3.5 w-3.5" />
            ) : (
              <Moon className="h-3.5 w-3.5" />
            )}
          </button>

          <button
            type="button"
            onClick={toggleShortcutsModal}
            title="Keyboard Shortcuts (?)"
            aria-label="Keyboard Shortcuts"
            className="inline-flex h-7 items-center gap-1 rounded-md border border-transparent px-1.5 font-mono text-[11px] font-semibold text-wb-text-secondary transition-colors hover:border-wb-border hover:bg-wb-surface hover:text-wb-text"
          >
            <Keyboard className="h-3.5 w-3.5" />
            <span>?</span>
          </button>
        </div>

        <div className="h-4 w-px bg-wb-border" aria-hidden="true" />

        {/* Export Actions */}
        <button
          type="button"
          disabled={!canExport}
          onClick={handleQuickCopyXml}
          title="Copies immediately if bundle fits in 1 part; opens Export Modal when split into multiple parts"
          className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-wb-border bg-wb-surface px-2.5 text-xs font-semibold text-wb-text transition-colors hover:bg-wb-elevated disabled:cursor-not-allowed disabled:opacity-40"
        >
          {copiedXml ? (
            <Check className="h-3.5 w-3.5 text-emerald-500" />
          ) : (
            <Copy className="h-3.5 w-3.5 text-wb-text-secondary" />
          )}
          <span>{copiedXml ? "Copied XML" : "Copy XML"}</span>
        </button>

        <button
          type="button"
          disabled={!canExport}
          onClick={() => setExportOpen(true)}
          className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md bg-wb-accent px-2.5 text-xs font-semibold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Download className="h-3.5 w-3.5" />
          <span>Export Bundle</span>
        </button>
      </header>

      <ExportModal isOpen={exportOpen} onClose={() => setExportOpen(false)} />
    </>
  );
}