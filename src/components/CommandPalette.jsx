import React, { useEffect, useMemo, useRef, useState, useCallback } from "react";
import {
  Search,
  AtSign,
  FileCode2,
  FileJson,
  FileText,
  FileImage,
  File,
  Cpu,
  Braces,
  X,
  CornerDownLeft,
  ArrowUp,
  ArrowDown,
  AlertCircle,
  Loader2,
} from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";
import { CONTEXT_META, getContextTooltip } from "../utils/contextMeta.js";

const MAX_FILE_RESULTS = 50;
const MAX_SYMBOL_RESULTS = 80;
const MAX_SYMBOL_BYTES = Math.floor(1.2 * 1024 * 1024);

const JS_SYMBOL_EXT_RE = /\.(js|mjs|cjs|ts|jsx|tsx)$/i;
const JSON_EXT_RE = /\.json$/i;
const HTML_CSS_EXT_RE = /\.(html?|css|scss|less)$/i;
const IMAGE_EXT_RE = /\.(png|jpe?g|gif|webp|ico|bmp|svg)$/i;

const SYMBOL_GUARD_HINT =
  "Symbol outline requires a strict-parsed canonical JS file <= 1.2 MB";

const CONTEXT_CLASS_MAP = {
  SW: "wb-ctx-sw",
  OFFSCREEN: "wb-ctx-offscreen",
  UI: "wb-ctx-ui",
  CS_ISOLATED: "wb-ctx-cs-iso",
  CS_MAIN: "wb-ctx-cs-main",
  SANDBOX: "wb-ctx-sandbox",
  WAR: "wb-ctx-war",
  UNKNOWN: "wb-ctx-unknown",
};

const SYMBOL_KIND_META = {
  function: { label: "fn", badge: "wb-badge-purple" },
  class: { label: "class", badge: "wb-badge-high" },
  const: { label: "const", badge: "wb-badge-info" },
  let: { label: "let", badge: "wb-badge-medium" },
  var: { label: "var", badge: "wb-badge-medium" },
  import: { label: "import", badge: "wb-badge-neutral" },
  param: { label: "param", badge: "wb-badge-neutral" },
  catch: { label: "catch", badge: "wb-badge-neutral" },
};

function formatCompactBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n >= 10240 ? 0 : 1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function isWordBoundary(str, idx) {
  if (idx === 0) return true;
  const prev = str.charCodeAt(idx - 1);
  // '/', '.', '-', '_', ' '
  return (
    prev === 47 ||
    prev === 46 ||
    prev === 45 ||
    prev === 95 ||
    prev === 32
  );
}

/**
 * Fast O(N) subsequence + substring scorer.
 * Returns a positive score when `token` matches `text`, or -1 when unmatched.
 */
function scoreSubsequence(text, token) {
  if (!token) return 0;
  const tLen = token.length;
  const sLen = text.length;
  if (tLen > sLen) return -1;

  if (text === token) return 320;
  if (text.startsWith(token)) return 260;

  const subIdx = text.indexOf(token);
  if (subIdx !== -1) {
    const boundaryBonus = isWordBoundary(text, subIdx) ? 35 : 0;
    return 185 + boundaryBonus - Math.min(subIdx, 60);
  }

  let qi = 0;
  let score = 40;
  let consecutive = 0;
  let lastMatchIdx = -2;

  for (let si = 0; si < sLen && qi < tLen; si++) {
    if (text.charCodeAt(si) === token.charCodeAt(qi)) {
      if (si === lastMatchIdx + 1) {
        consecutive += 1;
        score += 12 + Math.min(consecutive * 3, 18);
      } else {
        consecutive = 0;
        score += 4;
      }
      if (isWordBoundary(text, si)) {
        score += 14;
      }
      lastMatchIdx = si;
      qi += 1;
    }
  }

  if (qi < tLen) return -1;
  return score - Math.min(sLen - tLen, 45) * 0.35;
}

function scoreFileEntry(entry, tokens, openTabSet, dnrRuleSet, activePath) {
  const { file, pathLower, baseLower } = entry;

  let baseBoost = 0;
  if (file.path === "manifest.json") baseBoost += 140;
  else if (dnrRuleSet.has(file.path) || file.priorityGroup === "manifest_dnr")
    baseBoost += 95;
  else if (file.priorityGroup === "core_scripts") baseBoost += 70;
  else if (file.priorityGroup === "pages_styles") baseBoost += 28;

  if (openTabSet.has(file.path)) baseBoost += 60;
  if (file.path === activePath) baseBoost += 18;
  if (file.hasTrojanApi) baseBoost += 36;
  if ((file.sinks?.length ?? 0) > 0) {
    baseBoost += Math.min(24, file.sinks.length * 3);
  }

  if (file.isVendor || file.priorityGroup === "vendor") baseBoost -= 75;
  if (
    file.isLocale ||
    pathLower.startsWith("_locales/") ||
    pathLower.includes("/_locales/")
  ) {
    baseBoost -= 85;
  }
  if (file.priorityGroup === "noise_assets") baseBoost -= 42;
  if (file.isBinary) baseBoost -= 32;

  if (tokens.length === 0) {
    return baseBoost - Math.min(30, file.path.length * 0.2);
  }

  let matchScore = 0;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    const baseHit = scoreSubsequence(baseLower, tok);
    const pathHit = scoreSubsequence(pathLower, tok);
    if (baseHit < 0 && pathHit < 0) {
      return null;
    }
    const best =
      baseHit >= 0 ? Math.max(baseHit * 1.45 + 40, pathHit) : pathHit;
    matchScore += best;
  }

  return matchScore + baseBoost - Math.min(35, file.path.length * 0.25);
}

function renderFileIcon(file) {
  if (file.isWasm) {
    return <Cpu className="w-3.5 h-3.5 shrink-0 text-amber-400" />;
  }
  if (file.path === "manifest.json" || JSON_EXT_RE.test(file.path)) {
    return <FileJson className="w-3.5 h-3.5 shrink-0 text-amber-400" />;
  }
  if (JS_SYMBOL_EXT_RE.test(file.path)) {
    return <FileCode2 className="w-3.5 h-3.5 shrink-0 text-sky-400" />;
  }
  if (IMAGE_EXT_RE.test(file.path)) {
    return <FileImage className="w-3.5 h-3.5 shrink-0 text-emerald-400" />;
  }
  if (HTML_CSS_EXT_RE.test(file.path)) {
    return <FileText className="w-3.5 h-3.5 shrink-0 text-violet-400" />;
  }
  return <File className="w-3.5 h-3.5 shrink-0 text-wb-text-muted" />;
}

export default function CommandPalette() {
  const paletteMode = useWorkbenchStore((s) => s.paletteMode);
  const openPalette = useWorkbenchStore((s) => s.openPalette);
  const closePalette = useWorkbenchStore((s) => s.closePalette);
  const report = useWorkbenchStore((s) => s.report);
  const activePath = useWorkbenchStore((s) => s.activePath);
  const activeViewMode = useWorkbenchStore((s) => s.activeViewMode);
  const openTabs = useWorkbenchStore((s) => s.openTabs);
  const setActivePath = useWorkbenchStore((s) => s.setActivePath);
  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);
  const setFocusedPane = useWorkbenchStore((s) => s.setFocusedPane);
  const fetchFileSymbols = useWorkbenchStore((s) => s.fetchFileSymbols);

  const [inputValue, setInputValue] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [symbolState, setSymbolState] = useState({
    loading: false,
    forPath: null,
    index: null,
    errorReason: null,
  });

  const modalRef = useRef(null);
  const inputRef = useRef(null);
  const listRef = useRef(null);
  const rowRefs = useRef(new Map());
  const symbolReqCounterRef = useRef(0);
  const prevPaletteModeRef = useRef(null);

  const isOpen = Boolean(paletteMode && report);
  const effectiveMode = inputValue.startsWith("@") ? "symbols" : "files";

  const activeFile = useMemo(() => {
    if (!report || !activePath) return null;
    return report.files.find((f) => f.path === activePath) ?? null;
  }, [report, activePath]);

  // Synchronize input prefix whenever palette opens or external shortcut switches mode
  useEffect(() => {
    const prevMode = prevPaletteModeRef.current;
    prevPaletteModeRef.current = paletteMode;

    if (!paletteMode) {
      setInputValue("");
      setActiveIndex(0);
      return;
    }

    if (prevMode === null) {
      setInputValue(paletteMode === "symbols" ? "@" : "");
      setActiveIndex(0);
    } else if (paletteMode === "symbols" && !inputValue.startsWith("@")) {
      setInputValue("@");
      setActiveIndex(0);
    } else if (paletteMode === "files" && inputValue.startsWith("@")) {
      setInputValue(inputValue.slice(1));
      setActiveIndex(0);
    }

    const raf = requestAnimationFrame(() => {
      const el = inputRef.current;
      if (el) {
        el.focus();
        const len = el.value.length;
        el.setSelectionRange(len, len);
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [paletteMode]);

  // Precompute normalized file entries once per report
  const indexedFileEntries = useMemo(() => {
    if (!report?.files) return [];
    return report.files.map((file) => {
      const slashIdx = file.path.lastIndexOf("/");
      const dir = slashIdx >= 0 ? file.path.slice(0, slashIdx + 1) : "";
      const basename = slashIdx >= 0 ? file.path.slice(slashIdx + 1) : file.path;
      return {
        file,
        dir,
        basename,
        pathLower: file.path.toLowerCase(),
        baseLower: basename.toLowerCase(),
      };
    });
  }, [report?.files]);

  const openTabSet = useMemo(
    () => new Set((openTabs ?? []).map((t) => t.path)),
    [openTabs]
  );

  const dnrRuleSet = useMemo(
    () => new Set(report?.metadata?.dnrRulePaths ?? []),
    [report?.metadata?.dnrRulePaths]
  );

  // Explicit guard check for Symbol Outline mode
  const symbolGuard = useMemo(() => {
    if (!activePath || !activeFile) {
      return { supported: false, detail: "No active file selected." };
    }
    if (activeFile.isBinary) {
      return { supported: false, detail: "Active file is binary." };
    }
    if (!JS_SYMBOL_EXT_RE.test(activeFile.path)) {
      return { supported: false, detail: "Active file is not a JavaScript file." };
    }
    if (activeViewMode === "raw") {
      return {
        supported: false,
        detail: "Switch from Raw view back to Formatted/Canonical view.",
      };
    }
    if (activeFile.parseMode !== "strict") {
      return {
        supported: false,
        detail: `Current parse mode is "${activeFile.parseMode || "unknown"}".`,
      };
    }
    if ((activeFile.content?.length ?? 0) > MAX_SYMBOL_BYTES) {
      return {
        supported: false,
        detail: `File exceeds the 1.2 MB symbol indexing ceiling (${formatCompactBytes(activeFile.content.length)}).`,
      };
    }
    return { supported: true, detail: null };
  }, [activePath, activeFile, activeViewMode]);

  // Lazy-load symbols via Worker 3-file LRU cache when in symbols mode
  useEffect(() => {
    if (!isOpen || effectiveMode !== "symbols" || !symbolGuard.supported || !activePath) {
      symbolReqCounterRef.current += 1;
      setSymbolState((prev) =>
        prev.loading ? { ...prev, loading: false } : prev
      );
      return;
    }

    const reqId = ++symbolReqCounterRef.current;
    const targetPath = activePath;
    let cancelled = false;

    setSymbolState({
      loading: true,
      forPath: targetPath,
      index: null,
      errorReason: null,
    });

    fetchFileSymbols(targetPath).then((res) => {
      if (cancelled || reqId !== symbolReqCounterRef.current) return;
      const storeState = useWorkbenchStore.getState();
      if (
        storeState.paletteMode !== "symbols" ||
        storeState.activePath !== targetPath
      ) {
        return;
      }

      if (!res || !res.ok) {
        setSymbolState({
          loading: false,
          forPath: targetPath,
          index: null,
          errorReason: res?.reason || "unavailable",
        });
        return;
      }

      setSymbolState({
        loading: false,
        forPath: targetPath,
        index: res,
        errorReason: null,
      });
    });

    return () => {
      cancelled = true;
    };
  }, [isOpen, effectiveMode, symbolGuard.supported, activePath, fetchFileSymbols]);

  // Precompute active file lines for symbol snippet previews
  const activeFileLines = useMemo(() => {
    if (!activeFile || activeFile.isBinary || typeof activeFile.content !== "string") {
      return [];
    }
    return activeFile.content.split("\n");
  }, [activeFile]);

  // Fuzzy File Finder results (capped at top 50)
  const fileResults = useMemo(() => {
    if (!isOpen || effectiveMode !== "files") {
      return { items: [], totalMatches: 0 };
    }

    const trimmed = inputValue.trim().toLowerCase();
    const tokens = trimmed ? trimmed.split(/\s+/).filter(Boolean) : [];
    const scored = [];

    for (let i = 0; i < indexedFileEntries.length; i++) {
      const entry = indexedFileEntries[i];
      const score = scoreFileEntry(
        entry,
        tokens,
        openTabSet,
        dnrRuleSet,
        activePath
      );
      if (score !== null) {
        scored.push({ entry, score });
      }
    }

    scored.sort(
      (a, b) => b.score - a.score || a.entry.file.path.localeCompare(b.entry.file.path)
    );

    return {
      items: scored.slice(0, MAX_FILE_RESULTS).map((s) => s.entry),
      totalMatches: scored.length,
    };
  }, [isOpen, effectiveMode, inputValue, indexedFileEntries, openTabSet, dnrRuleSet, activePath]);

  // Symbol Outline results (capped at top 80, single-char loop params filtered unless queried)
  const symbolResults = useMemo(() => {
    if (
      !isOpen ||
      effectiveMode !== "symbols" ||
      !symbolGuard.supported ||
      symbolState.forPath !== activePath ||
      !symbolState.index?.ok
    ) {
      return { items: [], totalMatches: 0 };
    }

    const { defs, refs } = symbolState.index;
    const refCounts = new Map();
    for (let i = 0; i < refs.length; i++) {
      const defId = refs[i].defId;
      refCounts.set(defId, (refCounts.get(defId) ?? 0) + 1);
    }

    const queryRaw = inputValue.slice(1).trim().toLowerCase();
    const tokens = queryRaw ? queryRaw.split(/\s+/).filter(Boolean) : [];
    const hasQuery = tokens.length > 0;

    const matched = [];
    for (let i = 0; i < defs.length; i++) {
      const def = defs[i];
      if (!hasQuery && def.kind === "param" && def.name.length <= 1) {
        continue;
      }

      const nameLower = def.name.toLowerCase();
      const kindMeta = SYMBOL_KIND_META[def.kind] ?? {
        label: def.kind || "sym",
        badge: "wb-badge-neutral",
      };
      const kindLower = kindMeta.label.toLowerCase();
      const refCount = refCounts.get(def.id) ?? 0;

      let score = 0;
      if (hasQuery) {
        let total = 0;
        let ok = true;
        for (let t = 0; t < tokens.length; t++) {
          const tok = tokens[t];
          const nameHit = scoreSubsequence(nameLower, tok);
          const kindHit =
            kindLower === tok || kindLower.startsWith(tok) ? 80 : -1;
          if (nameHit < 0 && kindHit < 0) {
            ok = false;
            break;
          }
          total += Math.max(nameHit, kindHit);
        }
        if (!ok) continue;
        score =
          total +
          (def.kind === "function" || def.kind === "class" ? 25 : 0) +
          Math.min(15, refCount);
      }

      const lineText =
        def.line >= 1 && def.line <= activeFileLines.length
          ? activeFileLines[def.line - 1].trim().slice(0, 96)
          : "";

      matched.push({
        def,
        kindMeta,
        refCount,
        snippet: lineText,
        score,
      });
    }

    if (hasQuery) {
      matched.sort(
        (a, b) => b.score - a.score || a.def.line - b.def.line
      );
    } else {
      matched.sort((a, b) => a.def.line - b.def.line);
    }

    return {
      items: matched.slice(0, MAX_SYMBOL_RESULTS),
      totalMatches: matched.length,
    };
  }, [
    isOpen,
    effectiveMode,
    symbolGuard.supported,
    symbolState,
    activePath,
    inputValue,
    activeFileLines,
  ]);

  const currentItems =
    effectiveMode === "symbols" ? symbolResults.items : fileResults.items;
  const currentTotal =
    effectiveMode === "symbols"
      ? symbolResults.totalMatches
      : fileResults.totalMatches;

  const safeActiveIndex =
    currentItems.length > 0
      ? Math.min(activeIndex, currentItems.length - 1)
      : 0;

  // Reset highlighted index when mode/query/file changes
  useEffect(() => {
    setActiveIndex(0);
  }, [effectiveMode, inputValue, activePath]);

  // Keep highlighted row visible using local container scrollTop (never ancestor scrollIntoView)
  useEffect(() => {
    if (!isOpen || currentItems.length === 0) return;
    const listEl = listRef.current;
    const rowEl = rowRefs.current.get(safeActiveIndex);
    if (!listEl || !rowEl) return;

    const rowTop = rowEl.offsetTop;
    const rowBottom = rowTop + rowEl.offsetHeight;
    const viewTop = listEl.scrollTop;
    const viewBottom = viewTop + listEl.clientHeight;

    if (rowTop < viewTop) {
      listEl.scrollTop = rowTop;
    } else if (rowBottom > viewBottom) {
      listEl.scrollTop = rowBottom - listEl.clientHeight;
    }
  }, [isOpen, safeActiveIndex, currentItems.length]);

  const executeSelection = useCallback(
    (index) => {
      if (effectiveMode === "files") {
        const chosen = fileResults.items[index];
        if (!chosen) return;
        setActivePath(chosen.file.path);
        closePalette();
        setFocusedPane("editor");
      } else {
        const chosen = symbolResults.items[index];
        if (!chosen || !activePath) return;
        jumpToLocation(activePath, chosen.def.line);
        closePalette();
        setFocusedPane("editor");
      }
    },
    [
      effectiveMode,
      fileResults.items,
      symbolResults.items,
      activePath,
      setActivePath,
      jumpToLocation,
      closePalette,
      setFocusedPane,
    ]
  );

  // Capture-phase keyboard isolation so background workbench shortcuts never leak
  useEffect(() => {
    if (!isOpen) return;

    const handleCaptureKeyDown = (e) => {
      const mod = e.ctrlKey || e.metaKey;
      const keyLower = e.key.toLowerCase();

      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        closePalette();
        return;
      }

      if (mod && !e.shiftKey && (keyLower === "p" || keyLower === "k")) {
        e.preventDefault();
        e.stopPropagation();
        setInputValue((prev) => (prev.startsWith("@") ? prev.slice(1) : prev));
        openPalette("files");
        inputRef.current?.focus();
        return;
      }

      if (mod && e.shiftKey && keyLower === "o") {
        e.preventDefault();
        e.stopPropagation();
        setInputValue((prev) => (prev.startsWith("@") ? prev : `@${prev}`));
        openPalette("symbols");
        inputRef.current?.focus();
        return;
      }

      if (e.key === "ArrowDown") {
        e.preventDefault();
        e.stopPropagation();
        if (currentItems.length > 0) {
          setActiveIndex((prev) => (prev + 1) % currentItems.length);
        }
        return;
      }

      if (e.key === "ArrowUp") {
        e.preventDefault();
        e.stopPropagation();
        if (currentItems.length > 0) {
          setActiveIndex(
            (prev) => (prev - 1 + currentItems.length) % currentItems.length
          );
        }
        return;
      }

      if (e.key === "Enter") {
        e.preventDefault();
        e.stopPropagation();
        if (currentItems.length > 0) {
          executeSelection(safeActiveIndex);
        }
        return;
      }

      // If focus somehow moved outside the palette modal, trap keys and refocus input
      if (!modalRef.current?.contains(e.target)) {
        e.preventDefault();
        e.stopPropagation();
        inputRef.current?.focus();
      }
    };

    window.addEventListener("keydown", handleCaptureKeyDown, true);
    return () => {
      window.removeEventListener("keydown", handleCaptureKeyDown, true);
    };
  }, [
    isOpen,
    currentItems.length,
    safeActiveIndex,
    closePalette,
    openPalette,
    executeSelection,
  ]);

  const handleInputChange = (e) => {
    const nextVal = e.target.value;
    setInputValue(nextVal);
    if (nextVal.startsWith("@")) {
      if (paletteMode !== "symbols") openPalette("symbols");
    } else if (paletteMode !== "files") {
      openPalette("files");
    }
  };

  const handleSwitchMode = (targetMode) => {
    if (targetMode === "symbols") {
      setInputValue((prev) => (prev.startsWith("@") ? prev : `@${prev}`));
      openPalette("symbols");
    } else {
      setInputValue((prev) => (prev.startsWith("@") ? prev.slice(1) : prev));
      openPalette("files");
    }
    requestAnimationFrame(() => {
      const el = inputRef.current;
      if (el) {
        el.focus();
        const len = el.value.length;
        el.setSelectionRange(len, len);
      }
    });
  };

  if (!isOpen) return null;

  rowRefs.current.clear();

  const isCapped =
    effectiveMode === "files"
      ? currentTotal > MAX_FILE_RESULTS
      : currentTotal > MAX_SYMBOL_RESULTS;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[10vh] px-4 bg-black/55 backdrop-blur-[1px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          closePalette();
        }
      }}
      onKeyDown={(e) => {
        // Bubble-phase firewall: keep normal input keystrokes out of App.jsx window listeners
        e.stopPropagation();
      }}
      role="dialog"
      aria-modal="true"
      aria-label={
        effectiveMode === "symbols"
          ? "Symbol Outline Command Palette"
          : "Fuzzy File Finder Command Palette"
      }
    >
      <div
        ref={modalRef}
        className="w-full max-w-2xl rounded-lg border border-wb-border bg-wb-elevated text-wb-text shadow-2xl overflow-hidden flex flex-col max-h-[72vh]"
      >
        {/* Top Input Row */}
        <div className="flex items-center gap-2 px-3 py-2.5 border-b border-wb-border bg-wb-chrome">
          {effectiveMode === "symbols" ? (
            <AtSign className="w-4 h-4 shrink-0 text-wb-accent" />
          ) : (
            <Search className="w-4 h-4 shrink-0 text-wb-text-muted" />
          )}

          <input
            ref={inputRef}
            type="text"
            value={inputValue}
            onChange={handleInputChange}
            spellCheck={false}
            autoComplete="off"
            placeholder={
              effectiveMode === "symbols"
                ? "Filter symbols in active file (backspace @ for files)..."
                : "Jump to file... (type @ for Symbol Outline)"
            }
            className="flex-1 min-w-0 bg-transparent text-sm text-wb-text placeholder:text-wb-text-muted focus:outline-none font-mono"
          />

          {/* Mode Toggle Pills */}
          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => handleSwitchMode("files")}
              className={`px-1.5 py-0.5 rounded text-[11px] font-medium transition-colors ${
                effectiveMode === "files"
                  ? "wb-badge-info"
                  : "text-wb-text-muted hover:text-wb-text hover:bg-wb-surface"
              }`}
              title="Fuzzy File Finder (Ctrl+P / Ctrl+K)"
            >
              Files
            </button>
            <button
              type="button"
              onClick={() => handleSwitchMode("symbols")}
              className={`px-1.5 py-0.5 rounded text-[11px] font-medium transition-colors ${
                effectiveMode === "symbols"
                  ? "wb-badge-info"
                  : "text-wb-text-muted hover:text-wb-text hover:bg-wb-surface"
              }`}
              title="Symbol Outline for active file (@ or Ctrl+Shift+O)"
            >
              @ Symbols
            </button>
          </div>

          <button
            type="button"
            onClick={closePalette}
            className="p-1 rounded text-wb-text-muted hover:text-wb-text hover:bg-wb-surface shrink-0"
            title="Close (Esc)"
            aria-label="Close Command Palette"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Context Bar (Active file for symbols, or cap status for files) */}
        <div className="flex items-center justify-between gap-2 px-3 py-1.5 text-[11px] text-wb-text-muted border-b border-wb-border bg-wb-panel">
          {effectiveMode === "symbols" ? (
            <div className="flex items-center gap-1.5 min-w-0">
              <Braces className="w-3 h-3 shrink-0 text-wb-accent" />
              <span className="truncate font-mono">
                {activePath || "No active file"}
              </span>
            </div>
          ) : (
            <span>
              {isCapped
                ? `Showing top ${MAX_FILE_RESULTS} of ${currentTotal} matches`
                : `${currentTotal} ${currentTotal === 1 ? "file" : "files"}`}
            </span>
          )}

          {effectiveMode === "symbols" && symbolGuard.supported && !symbolState.loading && (
            <span className="shrink-0">
              {isCapped
                ? `Showing top ${MAX_SYMBOL_RESULTS} of ${currentTotal} symbols`
                : `${currentTotal} ${currentTotal === 1 ? "symbol" : "symbols"}`}
            </span>
          )}
        </div>

        {/* Results Body */}
        <div
          ref={listRef}
          className="relative flex-1 overflow-y-auto py-1 min-h-[160px] bg-wb-base"
          role="listbox"
        >
          {effectiveMode === "files" ? (
            fileResults.items.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-wb-text-muted">
                No files match &ldquo;{inputValue.trim()}&rdquo;.
              </div>
            ) : (
              fileResults.items.map((entry, idx) => {
                const { file, dir, basename } = entry;
                const isSelected = idx === safeActiveIndex;
                const primaryCtx = file.contexts?.[0] ?? null;
                const ctxMeta = primaryCtx ? CONTEXT_META[primaryCtx] : null;
                const ctxClass = primaryCtx
                  ? CONTEXT_CLASS_MAP[primaryCtx] ?? "wb-ctx-unknown"
                  : "";
                const sinkCount = file.sinks?.length ?? 0;
                const isTabOpen = openTabSet.has(file.path);

                return (
                  <button
                    key={file.path}
                    ref={(el) => {
                      if (el) rowRefs.current.set(idx, el);
                    }}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => executeSelection(idx)}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-1.5 text-left transition-colors border-l-2 ${
                      isSelected
                        ? "bg-wb-accent/15 border-wb-accent text-wb-text"
                        : "border-transparent hover:bg-wb-surface text-wb-text"
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      {renderFileIcon(file)}
                      <div className="min-w-0 truncate font-mono text-xs">
                        {dir && (
                          <span className="text-wb-text-muted">{dir}</span>
                        )}
                        <span className="font-semibold text-wb-text">
                          {basename}
                        </span>
                      </div>
                      {isTabOpen && (
                        <span
                          className="w-1.5 h-1.5 rounded-full bg-wb-accent shrink-0"
                          title="Open in tab bar"
                        />
                      )}
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {primaryCtx && (
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold leading-none ${ctxClass}`}
                          title={getContextTooltip(primaryCtx)}
                        >
                          {ctxMeta?.shortLabel ?? primaryCtx}
                        </span>
                      )}
                      {sinkCount > 0 && (
                        <span
                          className="wb-badge-high px-1.5 py-0.5 rounded text-[10px] font-semibold leading-none"
                          title={`${sinkCount} security ${sinkCount === 1 ? "sink" : "sinks"}`}
                        >
                          {sinkCount} {sinkCount === 1 ? "sink" : "sinks"}
                        </span>
                      )}
                      <span className="text-[10px] font-mono text-wb-text-muted tabular-nums min-w-[46px] text-right">
                        {formatCompactBytes(file.bytes)}
                      </span>
                    </div>
                  </button>
                );
              })
            )
          ) : !symbolGuard.supported ? (
            <div className="px-4 py-8 flex flex-col items-center justify-center text-center gap-1.5">
              <AlertCircle className="w-4 h-4 text-wb-text-muted" />
              <p className="text-xs font-medium text-wb-text">
                {SYMBOL_GUARD_HINT}
              </p>
              {symbolGuard.detail && (
                <p className="text-[11px] text-wb-text-muted">{symbolGuard.detail}</p>
              )}
            </div>
          ) : symbolState.loading ? (
            <div className="px-4 py-8 flex items-center justify-center gap-2 text-xs text-wb-text-muted">
              <Loader2 className="w-3.5 h-3.5 animate-spin text-wb-accent" />
              <span>Indexing symbols for {activePath}...</span>
            </div>
          ) : symbolState.errorReason ? (
            <div className="px-4 py-8 flex flex-col items-center justify-center text-center gap-1.5">
              <AlertCircle className="w-4 h-4 text-wb-text-muted" />
              <p className="text-xs font-medium text-wb-text">
                {SYMBOL_GUARD_HINT}
              </p>
              <p className="text-[11px] text-wb-text-muted">
                Reason: {symbolState.errorReason}
              </p>
            </div>
          ) : symbolResults.items.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-wb-text-muted">
              {inputValue.slice(1).trim()
                ? `No symbols match "${inputValue.slice(1).trim()}".`
                : "No local symbol definitions found in this file."}
            </div>
          ) : (
            symbolResults.items.map((item, idx) => {
              const { def, kindMeta, refCount, snippet } = item;
              const isSelected = idx === safeActiveIndex;

              return (
                <button
                  key={def.id}
                  ref={(el) => {
                    if (el) rowRefs.current.set(idx, el);
                  }}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => executeSelection(idx)}
                  className={`w-full flex items-center justify-between gap-2 px-3 py-1.5 text-left transition-colors border-l-2 ${
                    isSelected
                      ? "bg-wb-accent/15 border-wb-accent text-wb-text"
                      : "border-transparent hover:bg-wb-surface text-wb-text"
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    <span
                      className={`${kindMeta.badge} px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold leading-none shrink-0 min-w-[42px] text-center`}
                    >
                      {kindMeta.label}
                    </span>
                    <span className="font-mono text-xs font-semibold text-wb-text shrink-0">
                      {def.name}
                    </span>
                    {snippet && (
                      <span className="font-mono text-[11px] text-wb-text-muted truncate">
                        {snippet}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-2 shrink-0 font-mono text-[11px] text-wb-text-muted tabular-nums">
                    <span>
                      {refCount} {refCount === 1 ? "ref" : "refs"}
                    </span>
                    <span className="wb-badge-neutral px-1.5 py-0.5 rounded text-[10px] leading-none">
                      L{def.line}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Footer Hints */}
        <div className="flex items-center justify-between gap-2 px-3 py-1.5 border-t border-wb-border bg-wb-chrome text-[11px] text-wb-text-muted">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <ArrowUp className="w-3 h-3" />
              <ArrowDown className="w-3 h-3" />
              Navigate
            </span>
            <span className="inline-flex items-center gap-1">
              <CornerDownLeft className="w-3 h-3" />
              Jump
            </span>
            <span>Esc Close</span>
          </div>
          <span className="font-mono text-[10px]">
            Ctrl+P Files · @ / Ctrl+Shift+O Symbols
          </span>
        </div>
      </div>
    </div>
  );
}