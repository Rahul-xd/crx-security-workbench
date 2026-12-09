import { useEffect, useMemo, useState } from "react";
import { Check, Copy, Sun, Moon } from "lucide-react";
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

function formatCompactTokens(approxTokens) {
  const n = Number(approxTokens) || 0;
  if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`;
  if (n >= 1000) {
    const k = n / 1000;
    return k >= 100 ? `${Math.round(k)}k` : `${k.toFixed(1).replace(/\.0$/, "")}k`;
  }
  return String(n);
}

function formatTierShort(tier) {
  if (!tier) return "";
  const norm = String(tier).toUpperCase().replace(/^TIER_?/, "");
  if (norm === "1A" || norm === "T1A") return "T1A";
  if (norm === "1B" || norm === "T1B") return "T1B";
  if (norm === "2" || norm === "T2") return "T2";
  if (norm === "3" || norm === "T3") return "T3";
  return norm;
}

function getActiveFileTypePill(file) {
  if (!file) return null;

  if (file.isWasm) {
    return {
      label: "WASM",
      badgeClass: "wb-badge-purple",
      title: "WebAssembly binary module (pure-JS parsed)",
    };
  }
  if (file.isBinary) {
    return {
      label: "BINARY",
      badgeClass: "wb-badge-neutral",
      title: "Binary asset",
    };
  }

  const tier = formatTierShort(file.formatTier);
  if (file.parseMode === "strict") {
    return {
      label: tier ? `STRICT · ${tier}` : "STRICT",
      badgeClass: "wb-badge-info",
      title: `Strict Acorn AST parse${tier ? ` (${tier})` : ""}`,
    };
  }
  if (file.parseMode === "loose") {
    return {
      label: "LOOSE",
      badgeClass: "wb-badge-medium",
      title: "Loose Acorn AST fallback",
    };
  }
  if (file.parseMode === "regex" || file.parseMode === "regex-fallback") {
    return {
      label: "REGEX",
      badgeClass: "wb-badge-high",
      title: "Regex fallback scan",
    };
  }
  if (typeof file.parseMode === "string" && file.parseMode.startsWith("skipped")) {
    return {
      label: tier ? `SKIPPED · ${tier}` : "SKIPPED",
      badgeClass: "wb-badge-neutral",
      title: `Auto-AST skipped (${file.parseMode})`,
    };
  }
  return {
    label: "NON-JS",
    badgeClass: "wb-badge-neutral",
    title: "Non-JavaScript text file",
  };
}

function getTokenPillBadgeClass(approxTokens, selectedCount) {
  if (selectedCount === 0) return "wb-badge-neutral";
  if (approxTokens <= 80000) return "wb-badge-success";
  if (approxTokens <= 180000) return "wb-badge-medium";
  return "wb-badge-critical";
}

export default function StatusBar() {
  const report = useWorkbenchStore((s) => s.report);
  const runtime = useWorkbenchStore((s) => s.runtime);
  const activePath = useWorkbenchStore((s) => s.activePath);
  const tokenStats = useWorkbenchStore((s) => s.tokenStats);
  const theme = useWorkbenchStore((s) => s.theme);
  const toggleTheme = useWorkbenchStore((s) => s.toggleTheme);
  const editorIndentSize = useWorkbenchStore((s) => s.editorIndentSize);
  const editorFontSize = useWorkbenchStore((s) => s.editorFontSize);
  const codeFocusMode = useWorkbenchStore((s) => s.codeFocusMode);
  const cycleEditorIndentSize = useWorkbenchStore((s) => s.cycleEditorIndentSize);
  const cycleEditorFontSize = useWorkbenchStore((s) => s.cycleEditorFontSize);
  const toggleCodeFocusMode = useWorkbenchStore((s) => s.toggleCodeFocusMode);

  const [copiedId, setCopiedId] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [cursorPos, setCursorPos] = useState({
    line: 1,
    col: 1,
    visible: false,
  });

  const meta = report?.metadata ?? null;
  const stats = report?.stats ?? null;

  const activeFile = useMemo(() => {
    if (!report || !activePath) return null;
    return report.files.find((f) => f.path === activePath) ?? null;
  }, [report, activePath]);

  // Cursor position driven strictly via local window event (never stored in Zustand)
  useEffect(() => {
    const onCursorPos = (e) => {
      const detail = e?.detail;
      if (!detail || !detail.visible) {
        setCursorPos((prev) =>
          prev.visible ? { line: 1, col: 1, visible: false } : prev
        );
        return;
      }
      const line = Math.max(1, Math.trunc(Number(detail.line) || 1));
      const col = Math.max(1, Math.trunc(Number(detail.col) || 1));
      setCursorPos((prev) =>
        prev.visible && prev.line === line && prev.col === col
          ? prev
          : { line, col, visible: true }
      );
    };

    window.addEventListener("charlotte:cursor-pos", onCursorPos);
    return () => {
      window.removeEventListener("charlotte:cursor-pos", onCursorPos);
    };
  }, []);

  // Hide cursor readout immediately when package closes or binary/empty view activates
  useEffect(() => {
    if (!report || !activeFile || activeFile.isBinary) {
      setCursorPos((prev) =>
        prev.visible ? { line: 1, col: 1, visible: false } : prev
      );
    }
  }, [report, activeFile]);

  const handleCopyExtId = async () => {
    if (!meta?.extensionId) return;
    const ok = await copyTextSafe(meta.extensionId);
    if (ok) {
      setCopiedId(true);
      setTimeout(() => setCopiedId(false), 1400);
    }
  };

  const handleCopySha = async () => {
    if (!meta?.sha256) return;
    const ok = await copyTextSafe(meta.sha256);
    if (ok) {
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1400);
    }
  };

  const handleOpenExport = () => {
    if (codeFocusMode) {
      toggleCodeFocusMode();
      setTimeout(() => {
        window.dispatchEvent(new CustomEvent("charlotte:open-export"));
      }, 0);
      return;
    }
    window.dispatchEvent(new CustomEvent("charlotte:open-export"));
  };

  if (!report || !meta) {
    return (
      <footer className="flex h-6 shrink-0 items-center justify-between gap-3 border-t border-wb-border bg-wb-chrome px-2.5 font-mono text-[11px] text-wb-text-muted select-none">
        <span className="truncate">
          Charlotte v0.4.0 · 100% Local &amp; Air-Gap Safe
        </span>
        <button
          type="button"
          onClick={toggleTheme}
          title="Click to toggle Light/Dark theme"
          className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
        >
          {theme === "dark" ? (
            <Moon className="h-3 w-3" />
          ) : (
            <Sun className="h-3 w-3" />
          )}
          <span>{theme === "dark" ? "Dark" : "Light"}</span>
        </button>
      </footer>
    );
  }

  const isFolder = meta.format === "FOLDER";
  const shortSha = meta.sha256 ? meta.sha256.slice(0, 12) : "";
  const fileTypePill = getActiveFileTypePill(activeFile);
  const showCursor =
    cursorPos.visible && Boolean(activeFile) && !activeFile.isBinary;
  const tokenBadgeClass = getTokenPillBadgeClass(
    tokenStats.approxTokens,
    tokenStats.selectedCount
  );

  return (
    <footer className="flex h-6 shrink-0 items-center justify-between gap-2 overflow-hidden border-t border-wb-border bg-wb-chrome px-2.5 font-mono text-[11px] text-wb-text-secondary select-none">
      {/* Left Cluster: Manifest Version, Archive Format, Extension ID, SHA-256, Runtime */}
      <div className="flex min-w-0 items-center gap-2">
        <span
          className="inline-flex shrink-0 items-center gap-1 text-wb-text"
          title={
            meta.strippedWrapperDir
              ? `Manifest v${meta.manifestVersion ?? "?"} · ${meta.format} (stripped wrapper: ${meta.strippedWrapperDir}/)`
              : `Manifest v${meta.manifestVersion ?? "?"} · ${meta.format}`
          }
        >
          <span className="font-semibold text-wb-accent-text">
            MV{meta.manifestVersion ?? "?"}
          </span>
          <span className="text-wb-text-muted">·</span>
          <span className={isFolder ? "font-semibold text-wb-accent-text" : ""}>
            {meta.format}
          </span>
        </span>

        {meta.extensionId && (
          <>
            <span className="text-wb-border" aria-hidden="true">
              |
            </span>
            <button
              type="button"
              onClick={handleCopyExtId}
              title={`Chrome Extension ID (source: ${meta.extensionIdSource || "unknown"}) — Click to copy`}
              className="inline-flex max-w-[230px] items-center gap-1 truncate rounded px-1 py-0.5 text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
            >
              <span className="text-wb-text-muted">id:</span>
              <span className="truncate text-wb-text">{meta.extensionId}</span>
              {copiedId ? (
                <span className="inline-flex shrink-0 items-center gap-0.5 text-[10px] text-emerald-500">
                  <Check className="h-3 w-3" />
                  <span>Copied</span>
                </span>
              ) : (
                <Copy className="h-2.5 w-2.5 shrink-0 opacity-60" />
              )}
            </button>
          </>
        )}

        {shortSha && (
          <>
            <span className="text-wb-border" aria-hidden="true">
              |
            </span>
            <button
              type="button"
              onClick={handleCopySha}
              title={`Click to copy full SHA-256${isFolder ? " folder fingerprint" : ""}: ${meta.sha256}`}
              className="inline-flex shrink-0 items-center gap-1 rounded px-1 py-0.5 text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
            >
              <span>sha256:{shortSha}</span>
              {copiedSha ? (
                <span className="inline-flex items-center gap-0.5 text-[10px] text-emerald-500">
                  <Check className="h-3 w-3" />
                  <span>Copied</span>
                </span>
              ) : (
                <Copy className="h-2.5 w-2.5 opacity-60" />
              )}
            </button>
          </>
        )}

        <span className="text-wb-border" aria-hidden="true">
          |
        </span>

        <span
          title={
            runtime === "worker"
              ? `Parsed ${stats?.jsFilesParsed ?? 0} JS files in ${stats?.durationMs ?? 0}ms inside Web Worker`
              : `Parsed ${stats?.jsFilesParsed ?? 0} JS files in ${stats?.durationMs ?? 0}ms via main-thread fallback`
          }
          className="inline-flex shrink-0 items-center gap-1.5"
        >
          <span
            className={
              runtime === "worker"
                ? "h-2 w-2 rounded-full bg-emerald-500"
                : "h-2 w-2 rounded-full bg-amber-500"
            }
            aria-hidden="true"
          />
          <span>{runtime === "worker" ? "Worker" : "Fallback"}</span>
        </span>
      </div>

      {/* Right Cluster: Cursor Pos, Indent, Font Size, Focus Indicator, File Type, Tokens */}
      <div className="flex shrink-0 items-center gap-1.5">
        {showCursor && (
          <span
            className="tabular-nums text-wb-text-secondary"
            title="Active editor cursor position"
          >
            Ln {cursorPos.line}, Col {cursorPos.col}
          </span>
        )}

        {activeFile && !activeFile.isBinary && (
          <>
            <button
              type="button"
              onClick={cycleEditorIndentSize}
              title="Toggle visual indentation width (2 or 4 spaces; preserves exact AST offsets)"
              className="rounded px-1 py-px text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
            >
              Spaces: {editorIndentSize}
            </button>

            <button
              type="button"
              onClick={cycleEditorFontSize}
              title="Cycle editor font size (12px / 13px / 14px)"
              className="rounded px-1 py-px text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
            >
              {editorFontSize}px
            </button>
          </>
        )}

        {codeFocusMode && (
          <button
            type="button"
            onClick={toggleCodeFocusMode}
            title="Exit Fullscreen Code View (Alt+Z)"
            className="wb-badge-info rounded px-1.5 py-px text-[10px] leading-tight font-semibold transition-opacity hover:opacity-85"
          >
            Focus
          </button>
        )}

        {fileTypePill && (
          <span
            title={fileTypePill.title}
            className={`${fileTypePill.badgeClass} rounded px-1.5 py-px text-[10px] leading-tight font-semibold`}
          >
            {fileTypePill.label}
          </span>
        )}

        <button
          type="button"
          onClick={handleOpenExport}
          title={`Open Export Bundle modal · ${tokenStats.selectedCount} files selected (~${tokenStats.approxTokens.toLocaleString()} tokens; Green <= 80K, Amber <= 180K, Red > 180K)`}
          className={`${tokenBadgeClass} cursor-pointer rounded px-1.5 py-px text-[10px] leading-tight font-semibold transition-opacity hover:opacity-85`}
        >
          Selected: {tokenStats.selectedCount} files (~
          {formatCompactTokens(tokenStats.approxTokens)} tokens)
        </button>
      </div>
    </footer>
  );
}