import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Compartment,
  EditorState,
  RangeSet,
  RangeSetBuilder,
  StateEffect,
  StateField,
} from "@codemirror/state";
import {
  Decoration,
  EditorView,
  GutterMarker,
  ViewPlugin,
  drawSelection,
  gutter,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import {
  bracketMatching,
  defaultHighlightStyle,
  foldGutter,
  foldKeymap,
  syntaxHighlighting,
} from "@codemirror/language";
import { defaultKeymap } from "@codemirror/commands";
import {
  SearchQuery,
  closeSearchPanel,
  findNext,
  findPrevious,
  getSearchQuery,
  highlightSelectionMatches,
  openSearchPanel,
  search,
  searchKeymap,
  setSearchQuery,
} from "@codemirror/search";
import { oneDark } from "@codemirror/theme-one-dark";
import { javascript } from "@codemirror/lang-javascript";
import { json } from "@codemirror/lang-json";
import { html } from "@codemirror/lang-html";
import { css } from "@codemirror/lang-css";
import {
  Search,
  Cpu,
  FileArchive,
  FileJson,
  FileCode2,
  FileText,
  Image as ImageIcon,
  TriangleAlert,
  FileCode,
  WrapText,
  Copy,
  Check,
  Sparkles,
  Wand2,
  ScanSearch,
  Loader2,
  X,
  ChevronDown,
  ChevronUp,
  ChevronLeft,
  ChevronRight,
  ArrowLeft,
  ArrowRight,
  Flame,
  Pin,
  Hash,
  Maximize2,
  Minimize2,
  Bookmark,
  Trash2,
} from "lucide-react";
import { hasUltraLongLine } from "../engine/astNormalizer.js";
import {
  SYMBOL_INDEX_LIMITS,
  findSymbolAtOffset,
} from "../engine/symbolIndexer.js";
import {
  useWorkbenchStore,
  MAX_NOTE_CHARS,
  MAX_SNIPPET_CHARS,
} from "../store/useWorkbenchStore.js";
import { getContextTooltip } from "../utils/contextMeta.js";
import BinaryForensicCard from "./BinaryForensicCard.jsx";

const JS_EXT_RE = /\.(js|mjs|cjs|jsx|ts|tsx)$/i;
const FORMATTABLE_NON_JS_RE = /\.(json|html?|css)$/i;
const RASTER_EXT_RE = /\.(png|jpe?g|gif|webp|ico)$/i;
const SEARCH_COUNT_DEBOUNCE_THRESHOLD = 100_000;
const SEARCH_COUNT_DEBOUNCE_MS = 120;
const SEARCH_COUNT_CAP = 1000;
const CURSOR_THROTTLE_MS = 80;
const POPOVER_WIDTH_PX = 380;
const POPOVER_FLIP_THRESHOLD_PX = 320;
const LARGE_FILE_GUARD_BYTES = 1_200_000;
const RISK_RAIL_BUCKETS = 130;
const FLOW_PREVIEW_COUNTERPART_LIMIT = 3;
const FLOW_PREVIEW_LINE_CHARS = 90;

const TROJAN_SPECIAL_CHARS_RE =
  /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\uFEFF]/;

const BRIDGE_API_CALLEES = new Set([
  "sendMessage",
  "onMessage",
  "onMessageExternal",
  "addListener",
  "postMessage",
  "connect",
  "onConnect",
  "onConnectExternal",
  "onChanged",
  "set",
  "get",
]);

const IDENT_CHAR_RE = /[A-Za-z0-9_$]/;

const SINK_CATEGORY_ORDER = [
  "RHC/EVAL",
  "CHROME_API",
  "NETWORK",
  "DOM",
  "BRIDGE",
];

const SINK_CATEGORY_META = {
  "RHC/EVAL": {
    label: "RHC / Dynamic Exec",
    badge: "wb-badge-critical",
  },
  CHROME_API: {
    label: "Privileged Chrome APIs",
    badge: "wb-badge-high",
  },
  NETWORK: {
    label: "Network & Exfiltration",
    badge: "wb-badge-medium",
  },
  DOM: {
    label: "DOM / Cookies / Clipboard",
    badge: "wb-badge-medium",
  },
  BRIDGE: {
    label: "Cross-Context Bridges",
    badge: "wb-badge-info",
  },
};

const RISK_BADGE_CLASSES = {
  CRITICAL: "wb-badge-critical",
  HIGH: "wb-badge-high",
  MEDIUM: "wb-badge-medium",
  INFO: "wb-badge-info",
};

const CONTEXT_BADGE_CLASSES = {
  SW: "wb-ctx-sw",
  CS_MAIN: "wb-ctx-cs-main",
  CS_ISOLATED: "wb-ctx-cs-iso",
  UI: "wb-ctx-ui",
  OFFSCREEN: "wb-ctx-offscreen",
  SANDBOX: "wb-ctx-sandbox",
  WAR: "wb-ctx-war",
  UNKNOWN: "wb-ctx-unknown",
};

const BOOKMARK_TAGS = [
  { id: "suspicious", label: "Suspicious", activeClass: "wb-badge-critical" },
  { id: "todo", label: "TODO", activeClass: "wb-badge-medium" },
  { id: "benign", label: "Benign", activeClass: "wb-badge-success" },
];

const RISK_TICK_PRIORITY = {
  flow: 1,
  bookmark: 2,
  sink: 3,
  critical: 4,
};

const charlotteLightTheme = EditorView.theme(
  {
    "&": {
      backgroundColor: "var(--cm-editor-bg)",
      color: "var(--wb-text-primary)",
    },
    ".cm-content": {
      caretColor: "var(--wb-accent)",
    },
    ".cm-cursor, .cm-dropCursor": {
      borderLeftColor: "var(--wb-accent)",
    },
    ".cm-gutters": {
      backgroundColor: "var(--cm-gutter-bg)",
      color: "var(--cm-gutter-text)",
      borderRight: "1px solid var(--wb-border)",
    },
    ".cm-activeLine": {
      backgroundColor: "rgba(2, 132, 199, 0.06)",
    },
    ".cm-activeLineGutter": {
      backgroundColor: "rgba(2, 132, 199, 0.1)",
      color: "var(--wb-text-primary)",
    },
    "&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, .cm-selectionBackground, .cm-content ::selection":
      {
        backgroundColor: "rgba(2, 132, 199, 0.22)",
      },
    ".cm-searchMatch": {
      backgroundColor: "rgba(250, 204, 21, 0.35)",
      outline: "1px solid rgba(202, 138, 4, 0.55)",
    },
    ".cm-searchMatch.cm-searchMatch-selected": {
      backgroundColor: "rgba(249, 115, 22, 0.35)",
    },
    ".cm-matchingBracket": {
      backgroundColor: "rgba(2, 132, 199, 0.16)",
      outline: "1px solid rgba(2, 132, 199, 0.45)",
    },
  },
  { dark: false }
);

const charlotteLightExtension = [
  charlotteLightTheme,
  syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
];

/**
 * Pure-DOM renderer for Trojan-Source bidi & zero-width Unicode badges (zero innerHTML).
 */
function renderSpecialCharBadge(code, desc) {
  const hex = Number(code).toString(16).toUpperCase().padStart(4, "0");
  const label = desc || `Hidden Unicode U+${hex}`;
  const span = document.createElement("span");
  span.className = "cm-special-char-badge";
  span.textContent = `[U+${hex}]`;
  span.title = label;
  span.setAttribute("aria-label", label);
  return span;
}

const specialCharsExtension = highlightSpecialChars({
  addSpecialChars: TROJAN_SPECIAL_CHARS_RE,
  render: renderSpecialCharBadge,
});

function buildLargeFileExtensions(isLargeOrUltraLong) {
  if (isLargeOrUltraLong) return [];
  return [foldGutter(), highlightSelectionMatches({ maxMatches: 200 })];
}

/**
 * Viewport-only visual indentation expander (2-space -> 4-space) preserving 100% exact
 * document offsets for AST line numbers and symbolIndexer.js Ctrl+Click resolution.
 */
function buildVisualIndentDecorations(view) {
  const builder = new RangeSetBuilder();
  const { doc } = view.state;
  const processedLines = new Set();

  for (const { from, to } of view.visibleRanges) {
    let pos = from;
    while (pos <= to) {
      const line = doc.lineAt(pos);
      if (!processedLines.has(line.number)) {
        processedLines.add(line.number);
        const text = line.text;
        let spaces = 0;
        while (spaces < text.length && text.charCodeAt(spaces) === 32) {
          spaces += 1;
        }
        if (spaces > 0) {
          builder.add(
            line.from,
            line.from + spaces,
            Decoration.mark({
              attributes: { style: `padding-right: ${spaces}ch` },
            })
          );
        }
      }
      if (line.to >= to || line.to >= doc.length) break;
      pos = line.to + 1;
    }
  }

  return builder.finish();
}

const fourSpaceVisualIndentPlugin = ViewPlugin.fromClass(
  class {
    constructor(view) {
      this.decorations = buildVisualIndentDecorations(view);
    }

    update(update) {
      if (update.docChanged || update.viewportChanged) {
        this.decorations = buildVisualIndentDecorations(update.view);
      }
    }
  },
  {
    decorations: (v) => v.decorations,
  }
);

function buildFontSizeExtension(fontSize) {
  const safeSize = fontSize === 12 || fontSize === 14 ? fontSize : 13;
  return EditorView.theme({
    ".cm-content": {
      fontSize: `${safeSize}px`,
    },
  });
}

const setHighlightsEffect = StateEffect.define();
const setFlowGutterEffect = StateEffect.define();
const wrapCompartment = new Compartment();
const flowGutterCompartment = new Compartment();
const largeFileCompartment = new Compartment();
const themeCompartment = new Compartment();
const indentCompartment = new Compartment();
const fontSizeCompartment = new Compartment();

function getContextBadgeClass(ctx) {
  return CONTEXT_BADGE_CLASSES[ctx] || "wb-ctx-unknown";
}

function getTabIcon(path) {
  if (/\.wasm$/i.test(path)) {
    return <Cpu className="h-3 w-3 shrink-0 text-fuchsia-400" />;
  }
  if (/\.json$/i.test(path)) {
    return <FileJson className="h-3 w-3 shrink-0 text-amber-400" />;
  }
  if (JS_EXT_RE.test(path)) {
    return <FileCode2 className="h-3 w-3 shrink-0 text-sky-400" />;
  }
  if (/\.html?$/i.test(path)) {
    return <FileCode className="h-3 w-3 shrink-0 text-orange-400" />;
  }
  if (/\.css$/i.test(path)) {
    return <FileCode className="h-3 w-3 shrink-0 text-cyan-400" />;
  }
  if (RASTER_EXT_RE.test(path)) {
    return <ImageIcon className="h-3 w-3 shrink-0 text-emerald-400" />;
  }
  if (/\.(txt|md|xml|svg)$/i.test(path)) {
    return <FileText className="h-3 w-3 shrink-0 text-wb-text-secondary" />;
  }
  return <FileArchive className="h-3 w-3 shrink-0 text-wb-text-muted" />;
}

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

function countLinesFast(text) {
  if (!text) return 1;
  let count = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) count += 1;
  }
  return count;
}

/**
 * Zero-RPC in-memory extraction of [targetLine - 1, targetLine, targetLine + 1],
 * truncated to 90 chars per line so unformatted/minified code never blows out popover width.
 */
function extractTargetCodePreview(filesByPath, filePath, targetLine) {
  const file = filesByPath.get(filePath);
  if (
    !file ||
    file.isBinary ||
    typeof file.content !== "string" ||
    file.content.length === 0
  ) {
    return null;
  }

  const text = file.content;
  const safeTarget = Math.max(
    1,
    Number.isFinite(Number(targetLine)) ? Math.trunc(Number(targetLine)) : 1
  );
  const startLine = Math.max(1, safeTarget - 1);
  const endLine = safeTarget + 1;
  const rows = [];

  let currentLine = 1;
  let lineStart = 0;
  const len = text.length;

  while (currentLine <= endLine && lineStart <= len) {
    const nlIdx = text.indexOf("\n", lineStart);
    const lineEnd = nlIdx === -1 ? len : nlIdx;

    if (currentLine >= startLine) {
      let raw = text.slice(lineStart, lineEnd);
      if (raw.endsWith("\r")) raw = raw.slice(0, -1);
      const textClamped =
        raw.length > FLOW_PREVIEW_LINE_CHARS
          ? `${raw.slice(0, FLOW_PREVIEW_LINE_CHARS - 1)}…`
          : raw;
      rows.push({
        lineNum: currentLine,
        text: textClamped,
        isTarget: currentLine === safeTarget,
      });
    }

    if (nlIdx === -1) break;
    lineStart = nlIdx + 1;
    currentLine += 1;
  }

  return rows.length > 0 ? rows : null;
}

function sanitizeLineSnippet(lineText) {
  return String(lineText ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_SNIPPET_CHARS);
}

/**
 * Custom CodeMirror 6 semantic-themed search panel built purely with document.createElement (zero innerHTML).
 * Features live matchIndex / totalMatches counter debounced 120 ms on docs > 100 KB and capped at 1000+.
 */
function createCustomSearchPanel(view) {
  let queryState = getSearchQuery(view.state);
  let caseSensitive = Boolean(queryState.caseSensitive);
  let regexp = Boolean(queryState.regexp);
  let wholeWord = Boolean(queryState.wholeWord);
  let countTimerId = null;

  const dom = document.createElement("div");
  dom.className =
    "flex flex-wrap items-center gap-1.5 border-b border-wb-border bg-wb-chrome px-3 py-1.5 text-xs text-wb-text";

  const input = document.createElement("input");
  input.type = "text";
  input.value = queryState.search || "";
  input.placeholder = "Find in file (Enter = next, Shift+Enter = prev)...";
  input.setAttribute("aria-label", "Find in file");
  input.setAttribute("main-field", "true");
  input.className =
    "min-w-[160px] flex-1 max-w-[320px] rounded border border-wb-border bg-wb-base px-2 py-1 font-mono text-xs text-wb-text placeholder-wb-text-muted outline-none focus:border-wb-accent";

  const countBadge = document.createElement("span");
  countBadge.className =
    "min-w-[64px] text-center font-mono text-[11px] text-wb-text-secondary";
  countBadge.textContent = "0 / 0";

  const makeToggleBtn = (label, title) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = label;
    btn.title = title;
    btn.className =
      "rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold transition";
    return btn;
  };

  const makeActionBtn = (label, title) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = label;
    btn.title = title;
    btn.className =
      "rounded border border-wb-border bg-wb-surface px-2 py-0.5 text-[11px] font-medium text-wb-text hover:bg-wb-elevated";
    return btn;
  };

  const caseBtn = makeToggleBtn("Aa", "Match Case");
  const regexBtn = makeToggleBtn(".*", "Regular Expression");
  const wordBtn = makeToggleBtn("\\b", "Whole Word");
  const prevBtn = makeActionBtn("Prev", "Previous match (Shift+Enter)");
  const nextBtn = makeActionBtn("Next", "Next match (Enter)");
  const closeBtn = makeActionBtn("Esc", "Close search panel (Esc)");

  const applyToggleStyle = (btn, active) => {
    if (active) {
      btn.className =
        "rounded border border-wb-accent bg-wb-accent px-1.5 py-0.5 font-mono text-[11px] font-semibold text-white transition";
    } else {
      btn.className =
        "rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 font-mono text-[11px] font-semibold text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text transition";
    }
  };

  const syncToggleButtons = () => {
    applyToggleStyle(caseBtn, caseSensitive);
    applyToggleStyle(regexBtn, regexp);
    applyToggleStyle(wordBtn, wholeWord);
  };

  const computeMatchCount = () => {
    const state = view.state;
    const currentQuery = getSearchQuery(state);

    if (!currentQuery.search) {
      input.classList.remove("border-red-500");
      countBadge.className =
        "min-w-[64px] text-center font-mono text-[11px] text-wb-text-muted";
      countBadge.textContent = "0 / 0";
      return;
    }

    if (!currentQuery.valid) {
      input.classList.add("border-red-500");
      countBadge.className =
        "min-w-[84px] text-center font-mono text-[11px] font-semibold text-wb-danger-text";
      countBadge.textContent = "Invalid regex";
      return;
    }

    input.classList.remove("border-red-500");

    try {
      const cursor = currentQuery.getCursor(state.doc);
      const sel = state.selection.main;
      let count = 0;
      let activeIndex = 0;
      let lastFrom = -1;
      let capped = false;

      while (!cursor.next().done) {
        count += 1;
        if (count > SEARCH_COUNT_CAP) {
          capped = true;
          break;
        }
        const { from, to } = cursor.value;
        lastFrom = from;
        if (from === sel.from && to === sel.to) {
          activeIndex = count;
        }
      }

      if (capped) {
        countBadge.className =
          "wb-badge-medium min-w-[74px] rounded px-1 text-center font-mono text-[11px]";
        if (activeIndex > 0) {
          countBadge.textContent = `${activeIndex} / ${SEARCH_COUNT_CAP}+`;
        } else if (sel.from > lastFrom) {
          countBadge.textContent = `>${SEARCH_COUNT_CAP} / ${SEARCH_COUNT_CAP}+`;
        } else {
          countBadge.textContent = `0 / ${SEARCH_COUNT_CAP}+`;
        }
      } else if (count === 0) {
        countBadge.className =
          "min-w-[64px] text-center font-mono text-[11px] text-wb-danger-text";
        countBadge.textContent = "0 / 0";
      } else {
        countBadge.className =
          "min-w-[64px] text-center font-mono text-[11px] font-semibold text-wb-accent-text";
        countBadge.textContent = `${activeIndex} / ${count}`;
      }
    } catch {
      countBadge.className =
        "min-w-[84px] text-center font-mono text-[11px] font-semibold text-wb-danger-text";
      countBadge.textContent = "Invalid regex";
    }
  };

  const scheduleMatchCount = () => {
    if (countTimerId !== null) {
      clearTimeout(countTimerId);
      countTimerId = null;
    }
    if (view.state.doc.length > SEARCH_COUNT_DEBOUNCE_THRESHOLD) {
      countTimerId = setTimeout(() => {
        countTimerId = null;
        computeMatchCount();
      }, SEARCH_COUNT_DEBOUNCE_MS);
    } else {
      computeMatchCount();
    }
  };

  const commitQuery = () => {
    const next = new SearchQuery({
      search: input.value,
      caseSensitive,
      regexp,
      wholeWord,
    });
    queryState = next;
    view.dispatch({ effects: setSearchQuery.of(next) });
    scheduleMatchCount();
  };

  input.addEventListener("input", commitQuery);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      if (e.shiftKey) {
        findPrevious(view);
      } else {
        findNext(view);
      }
      scheduleMatchCount();
    } else if (e.key === "Escape") {
      e.preventDefault();
      closeSearchPanel(view);
      view.focus();
    }
  });

  caseBtn.addEventListener("click", () => {
    caseSensitive = !caseSensitive;
    syncToggleButtons();
    commitQuery();
    input.focus();
  });

  regexBtn.addEventListener("click", () => {
    regexp = !regexp;
    syncToggleButtons();
    commitQuery();
    input.focus();
  });

  wordBtn.addEventListener("click", () => {
    wholeWord = !wholeWord;
    syncToggleButtons();
    commitQuery();
    input.focus();
  });

  prevBtn.addEventListener("click", () => {
    findPrevious(view);
    scheduleMatchCount();
  });

  nextBtn.addEventListener("click", () => {
    findNext(view);
    scheduleMatchCount();
  });

  closeBtn.addEventListener("click", () => {
    closeSearchPanel(view);
    view.focus();
  });

  syncToggleButtons();
  dom.append(
    input,
    countBadge,
    caseBtn,
    regexBtn,
    wordBtn,
    prevBtn,
    nextBtn,
    closeBtn
  );

  return {
    top: true,
    dom,
    mount() {
      input.focus();
      input.select();
      scheduleMatchCount();
    },
    update(viewUpdate) {
      const latestQuery = getSearchQuery(viewUpdate.state);
      const queryChanged = !latestQuery.eq(queryState);

      if (queryChanged) {
        queryState = latestQuery;
        if (input.value !== latestQuery.search) {
          input.value = latestQuery.search;
        }
        caseSensitive = Boolean(latestQuery.caseSensitive);
        regexp = Boolean(latestQuery.regexp);
        wholeWord = Boolean(latestQuery.wholeWord);
        syncToggleButtons();
      }

      if (queryChanged || viewUpdate.docChanged || viewUpdate.selectionSet) {
        scheduleMatchCount();
      }
    },
    destroy() {
      if (countTimerId !== null) {
        clearTimeout(countTimerId);
        countTimerId = null;
      }
    },
  };
}

class SinkGutterMarker extends GutterMarker {
  constructor(isCritical, tooltip) {
    super();
    this.isCritical = isCritical;
    this.tooltip = tooltip;
  }

  eq(other) {
    return (
      other instanceof SinkGutterMarker &&
      this.isCritical === other.isCritical &&
      this.tooltip === other.tooltip
    );
  }

  toDOM() {
    const wrapper = document.createElement("span");
    wrapper.className = "cm-sink-gutter";
    wrapper.title = this.tooltip;

    const dot = document.createElement("span");
    dot.className = this.isCritical
      ? "cm-sink-dot cm-sink-dot-critical"
      : "cm-sink-dot";
    wrapper.appendChild(dot);
    return wrapper;
  }
}

class FlowGutterMarker extends GutterMarker {
  constructor(lineNum, hasChain, tooltip, onClickRef) {
    super();
    this.lineNum = lineNum;
    this.hasChain = hasChain;
    this.tooltip = tooltip;
    this.onClickRef = onClickRef;
  }

  eq(other) {
    return (
      other instanceof FlowGutterMarker &&
      this.lineNum === other.lineNum &&
      this.hasChain === other.hasChain &&
      this.tooltip === other.tooltip
    );
  }

  toDOM() {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "⇄";
    btn.title = this.tooltip;
    btn.className = this.hasChain
      ? "cm-flow-marker cm-flow-marker-chain"
      : "cm-flow-marker";
    btn.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
      const rect = btn.getBoundingClientRect();
      this.onClickRef.current?.(this.lineNum, {
        left: rect.right + 4,
        top: rect.top,
        bottom: rect.bottom,
      });
    });
    return btn;
  }
}

function clampLine(rawLine, maxLines) {
  const parsed = Number.isFinite(Number(rawLine))
    ? Math.trunc(Number(rawLine))
    : 1;
  return Math.min(Math.max(1, parsed), Math.max(1, maxLines));
}

function collectLineMeta(doc, payload) {
  const byLine = new Map();
  const maxLines = doc.lines;

  const ensureEntry = (lineNum) => {
    let entry = byLine.get(lineNum);
    if (!entry) {
      entry = {
        isSink: false,
        isCritical: false,
        isJump: false,
        notes: [],
      };
      byLine.set(lineNum, entry);
    }
    return entry;
  };

  for (const sink of payload.sinks ?? []) {
    const lineNum = clampLine(sink.line, maxLines);
    const entry = ensureEntry(lineNum);
    entry.isSink = true;
    if (sink.category === "RHC/EVAL" || sink.severity === "CRITICAL") {
      entry.isCritical = true;
    }
    entry.notes.push(`[${sink.category}] ${sink.label}`);
  }

  for (const finding of payload.findings ?? []) {
    const lineNum = clampLine(finding.line, maxLines);
    const entry = ensureEntry(lineNum);
    entry.isSink = true;
    if (finding.severity === "CRITICAL" || finding.severity === "HIGH") {
      entry.isCritical = true;
    }
    entry.notes.push(`[${finding.severity}] ${finding.ruleId}`);
  }

  if (payload.jumpLine !== null && payload.jumpLine !== undefined) {
    const jumpNum = clampLine(payload.jumpLine, maxLines);
    const entry = ensureEntry(jumpNum);
    entry.isJump = true;
  }

  const sortedLines = [...byLine.keys()].sort((a, b) => a - b);
  return { byLine, sortedLines };
}

function buildLineDecorations(doc, payload) {
  const { byLine, sortedLines } = collectLineMeta(doc, payload);
  const builder = new RangeSetBuilder();

  for (const lineNum of sortedLines) {
    const meta = byLine.get(lineNum);
    const classes = [];
    if (meta.isCritical) {
      classes.push("cm-critical-line");
    } else if (meta.isSink) {
      classes.push("cm-sink-line");
    }
    if (meta.isJump) {
      classes.push("cm-jump-line");
    }
    if (classes.length === 0) continue;

    const lineStart = doc.line(lineNum).from;
    builder.add(
      lineStart,
      lineStart,
      Decoration.line({ class: classes.join(" ") })
    );
  }

  return builder.finish();
}

function buildGutterMarkers(doc, payload) {
  const { byLine, sortedLines } = collectLineMeta(doc, payload);
  const builder = new RangeSetBuilder();

  for (const lineNum of sortedLines) {
    const meta = byLine.get(lineNum);
    if (!meta.isSink && !meta.isCritical) continue;

    const lineStart = doc.line(lineNum).from;
    const tooltip = [...new Set(meta.notes)].join(" | ");
    builder.add(
      lineStart,
      lineStart,
      new SinkGutterMarker(meta.isCritical, tooltip)
    );
  }

  return builder.finish();
}

function buildFlowGutterMarkers(doc, lineMap, onClickRef) {
  if (!lineMap || lineMap.size === 0) return RangeSet.empty;

  const maxLines = doc.lines;
  const normalizedByLine = new Map();

  for (const [rawLine, targets] of lineMap.entries()) {
    if (!Array.isArray(targets) || targets.length === 0) continue;
    const clamped = clampLine(rawLine, maxLines);
    if (!normalizedByLine.has(clamped)) {
      normalizedByLine.set(clamped, []);
    }
    normalizedByLine.get(clamped).push(...targets);
  }

  const sortedLines = [...normalizedByLine.keys()].sort((a, b) => a - b);
  const builder = new RangeSetBuilder();

  for (const lineNum of sortedLines) {
    const targets = normalizedByLine.get(lineNum);
    const hasChain = targets.some((t) => t.kind === "chain");
    const uniqueCount = getUniqueFlowLocations(targets).length;
    const tooltip =
      uniqueCount === 1
        ? `Jump to ${targets[0].targetFile}:L${targets[0].targetLine} (${targets[0].route})`
        : `${targets.length} cross-context links on L${lineNum} — click to inspect`;
    const lineStart = doc.line(lineNum).from;
    builder.add(
      lineStart,
      lineStart,
      new FlowGutterMarker(lineNum, hasChain, tooltip, onClickRef)
    );
  }

  return builder.finish();
}

const lineHighlightField = StateField.define({
  create() {
    return Decoration.none;
  },
  update(decorations, tr) {
    for (const effect of tr.effects) {
      if (effect.is(setHighlightsEffect)) {
        return buildLineDecorations(tr.state.doc, effect.value);
      }
    }
    if (tr.docChanged) {
      return decorations.map(tr.changes);
    }
    return decorations;
  },
  provide: (field) => EditorView.decorations.from(field),
});

const sinkGutterField = StateField.define({
  create() {
    return RangeSet.empty;
  },
  update(markers, tr) {
    for (const effect of tr.effects) {
      if (effect.is(setHighlightsEffect)) {
        return buildGutterMarkers(tr.state.doc, effect.value);
      }
    }
    if (tr.docChanged) {
      return markers.map(tr.changes);
    }
    return markers;
  },
});

const flowGutterField = StateField.define({
  create() {
    return RangeSet.empty;
  },
  update(markers, tr) {
    for (const effect of tr.effects) {
      if (effect.is(setFlowGutterEffect)) {
        return buildFlowGutterMarkers(
          tr.state.doc,
          effect.value.lineMap,
          effect.value.onClickRef
        );
      }
    }
    if (tr.docChanged) {
      return markers.map(tr.changes);
    }
    return markers;
  },
});

const sinkGutterExtension = gutter({
  class: "cm-sink-gutter-col",
  markers: (view) => view.state.field(sinkGutterField),
});

const flowGutterExtension = gutter({
  class: "cm-flow-gutter",
  markers: (view) => view.state.field(flowGutterField),
});

function getLanguageExtension(filePath) {
  if (/\.(js|mjs|cjs|jsx)$/i.test(filePath)) {
    return javascript({ jsx: /\.jsx$/i.test(filePath), typescript: false });
  }
  if (/\.(ts|tsx)$/i.test(filePath)) {
    return javascript({ jsx: /\.tsx$/i.test(filePath), typescript: true });
  }
  if (/\.json$/i.test(filePath)) {
    return json();
  }
  if (/\.html?$/i.test(filePath)) {
    return html();
  }
  if (/\.css$/i.test(filePath)) {
    return css();
  }
  return [];
}

function createReadOnlyState(
  content,
  filePath,
  enableWrap,
  enableFlowGutter,
  isLargeFileGuard,
  theme,
  indentSize,
  fontSize,
  ctrlClickHandlerRef,
  cursorReporterRef
) {
  return EditorState.create({
    doc: content ?? "",
    extensions: [
      EditorState.readOnly.of(true),
      themeCompartment.of(
        theme === "light" ? charlotteLightExtension : oneDark
      ),
      fontSizeCompartment.of(buildFontSizeExtension(fontSize)),
      indentCompartment.of(
        indentSize === 4 ? fourSpaceVisualIndentPlugin : []
      ),
      specialCharsExtension,
      lineNumbers(),
      sinkGutterExtension,
      flowGutterCompartment.of(enableFlowGutter ? flowGutterExtension : []),
      largeFileCompartment.of(buildLargeFileExtensions(isLargeFileGuard)),
      drawSelection(),
      highlightActiveLine(),
      highlightActiveLineGutter(),
      bracketMatching(),
      search({ top: true, createPanel: createCustomSearchPanel }),
      keymap.of([...searchKeymap, ...foldKeymap, ...defaultKeymap]),
      wrapCompartment.of(enableWrap ? EditorView.lineWrapping : []),
      lineHighlightField,
      sinkGutterField,
      flowGutterField,
      EditorView.updateListener.of((update) => {
        if (update.selectionSet || update.docChanged) {
          cursorReporterRef.current?.(update.view);
        }
      }),
      EditorView.domEventHandlers({
        mousedown(event, view) {
          if ((event.ctrlKey || event.metaKey) && event.button === 0) {
            return Boolean(ctrlClickHandlerRef.current?.(event, view));
          }
          return false;
        },
      }),
      getLanguageExtension(filePath),
    ],
  });
}

function extractTokenAtPos(doc, pos) {
  const line = doc.lineAt(pos);
  const lineText = line.text;
  const col = Math.max(0, Math.min(lineText.length, pos - line.from));

  const quoteRe = /(["'`])((?:\\.|(?!\1).)*)\1/g;
  let match;
  while ((match = quoteRe.exec(lineText)) !== null) {
    const startCol = match.index;
    const endCol = match.index + match[0].length;
    if (col >= startCol && col <= endCol) {
      return {
        type: "string",
        text: match[2],
        start: line.from + startCol,
        end: line.from + endCol,
      };
    }
  }

  let startCol = col;
  let endCol = col;
  if (startCol > 0 && !IDENT_CHAR_RE.test(lineText[startCol] || "")) {
    if (IDENT_CHAR_RE.test(lineText[startCol - 1] || "")) {
      startCol -= 1;
      endCol = startCol;
    }
  }
  while (startCol > 0 && IDENT_CHAR_RE.test(lineText[startCol - 1])) {
    startCol -= 1;
  }
  while (endCol < lineText.length && IDENT_CHAR_RE.test(lineText[endCol])) {
    endCol += 1;
  }

  if (endCol > startCol) {
    return {
      type: "ident",
      text: lineText.slice(startCol, endCol),
      start: line.from + startCol,
      end: line.from + endCol,
    };
  }

  return null;
}

function getUniqueFlowLocations(targets) {
  const seen = new Set();
  const unique = [];
  for (const t of targets ?? []) {
    const key = `${t.targetFile}::${t.targetLine}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(t);
    }
  }
  return unique;
}

function computeAnchoredPopoverStyle(anchor) {
  const vw = typeof window !== "undefined" ? window.innerWidth : 1366;
  const vh = typeof window !== "undefined" ? window.innerHeight : 768;
  const flipUp = anchor.bottom > vh - POPOVER_FLIP_THRESHOLD_PX;
  const left = Math.max(8, Math.min(anchor.left, vw - POPOVER_WIDTH_PX - 8));

  if (flipUp) {
    return {
      left: `${Math.round(left)}px`,
      bottom: `${Math.max(8, Math.round(vh - anchor.top + 6))}px`,
      width: `${POPOVER_WIDTH_PX}px`,
    };
  }

  return {
    left: `${Math.round(left)}px`,
    top: `${Math.max(8, Math.round(anchor.bottom + 6))}px`,
    width: `${POPOVER_WIDTH_PX}px`,
  };
}

function getFormattedModeLabel(normalizationMode) {
  if (normalizationMode === "ast-astring") return "Formatted (AST)";
  if (normalizationMode === "light-format") return "Formatted (Fast)";
  return "Formatted";
}

function summarizeDeobfuscation(stats) {
  if (!stats || typeof stats !== "object") return null;
  const parts = [];
  let total = 0;

  const entries = [
    [stats.decodedEscapes ?? 0, "hex/unicode escape", "hex/unicode escapes"],
    [stats.foldedConcats ?? 0, "string concat", "string concats"],
    [stats.decodedAtob ?? 0, "atob() call", "atob() calls"],
    [stats.decodedCharCode ?? 0, "fromCharCode() call", "fromCharCode() calls"],
    [stats.unwrappedProps ?? 0, "bracket prop", "bracket props"],
  ];

  for (const [count, singular, plural] of entries) {
    if (count > 0) {
      total += count;
      parts.push(`${count} ${count === 1 ? singular : plural}`);
    }
  }

  if (total === 0) return null;
  return {
    total,
    tooltip: `${total} decoded: ${parts.join(", ")}`,
  };
}

function matchesSinkSeverity(sink, filter) {
  if (filter === "ALL") return true;
  if (filter === "CRITICAL/HIGH") {
    return (
      sink.severity === "CRITICAL" ||
      sink.severity === "HIGH" ||
      sink.category === "RHC/EVAL"
    );
  }
  return sink.severity === filter;
}

function formatBytesDetailed(bytes) {
  if (!Number.isFinite(bytes)) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KB (${bytes.toLocaleString()} B)`;
  }
  return `${(bytes / 1024 / 1024).toFixed(2)} MB (${bytes.toLocaleString()} B)`;
}

function getPathParts(filePath) {
  const clean = String(filePath || "");
  const parts = clean.split("/");
  const basename = parts[parts.length - 1] || clean;
  const parent = parts.length > 1 ? parts[parts.length - 2] : "";
  return { parts, basename, parent };
}

export default function CodeViewer() {
  const report = useWorkbenchStore((s) => s.report);
  const theme = useWorkbenchStore((s) => s.theme);
  const editorIndentSize = useWorkbenchStore((s) => s.editorIndentSize);
  const editorFontSize = useWorkbenchStore((s) => s.editorFontSize);
  const codeFocusMode = useWorkbenchStore((s) => s.codeFocusMode);
  const openTabs = useWorkbenchStore((s) => s.openTabs);
  const activePath = useWorkbenchStore((s) => s.activePath);
  const activeViewMode = useWorkbenchStore((s) => s.activeViewMode);
  const busyFilePath = useWorkbenchStore((s) => s.busyFilePath);
  const fileActionNotice = useWorkbenchStore((s) => s.fileActionNotice);
  const wordWrap = useWorkbenchStore((s) => s.wordWrap);
  const jumpTarget = useWorkbenchStore((s) => s.jumpTarget);
  const jumpBackCount = useWorkbenchStore((s) => s.jumpBackStack.length);
  const jumpForwardCount = useWorkbenchStore((s) => s.jumpForwardStack.length);
  const activeBookmarks = useWorkbenchStore((s) => s.activeBookmarks);
  const cachedActiveHash = useWorkbenchStore((s) =>
    s.activePath ? s.fileHashesByPath[s.activePath] || null : null
  );

  const setActivePath = useWorkbenchStore((s) => s.setActivePath);
  const closeTab = useWorkbenchStore((s) => s.closeTab);
  const closeOtherTabs = useWorkbenchStore((s) => s.closeOtherTabs);
  const togglePinTab = useWorkbenchStore((s) => s.togglePinTab);
  const toggleCodeFocusMode = useWorkbenchStore((s) => s.toggleCodeFocusMode);
  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);
  const navigateJumpBack = useWorkbenchStore((s) => s.navigateJumpBack);
  const navigateJumpForward = useWorkbenchStore((s) => s.navigateJumpForward);
  const fetchFileSymbols = useWorkbenchStore((s) => s.fetchFileSymbols);
  const computeFileSha256 = useWorkbenchStore((s) => s.computeFileSha256);
  const upsertBookmark = useWorkbenchStore((s) => s.upsertBookmark);
  const removeBookmark = useWorkbenchStore((s) => s.removeBookmark);
  const setActiveViewMode = useWorkbenchStore((s) => s.setActiveViewMode);
  const toggleWordWrap = useWorkbenchStore((s) => s.toggleWordWrap);
  const normalizeActiveFile = useWorkbenchStore((s) => s.normalizeActiveFile);
  const forceScanActiveFile = useWorkbenchStore((s) => s.forceScanActiveFile);
  const clearFileActionNotice = useWorkbenchStore(
    (s) => s.clearFileActionNotice
  );

  const [copiedFile, setCopiedFile] = useState(false);
  const [copiedFileSha, setCopiedFileSha] = useState(false);
  const [hashingFileSha, setHashingFileSha] = useState(false);
  const [sinksDrawerOpen, setSinksDrawerOpen] = useState(false);
  const [sinkSeverityFilter, setSinkSeverityFilter] = useState("ALL");
  const [dismissedLongLineBanner, setDismissedLongLineBanner] = useState(false);
  const [activeSinkIndex, setActiveSinkIndex] = useState(-1);
  const [wrapNotice, setWrapNotice] = useState(null);
  const [navPopover, setNavPopover] = useState(null);
  const [bookmarkComposer, setBookmarkComposer] = useState(null);
  const [bookmarkNotice, setBookmarkNotice] = useState(null);

  const editorHostRef = useRef(null);
  const popoverRef = useRef(null);
  const bookmarkNoteInputRef = useRef(null);
  const bookmarkNoticeTimerRef = useRef(null);
  const tabStripRef = useRef(null);
  const activeTabRef = useRef(null);
  const viewRef = useRef(null);
  const loadedDocRef = useRef({ file: null, viewMode: null });
  const lastScrolledNonceRef = useRef(null);
  const sinkStepCursorRef = useRef({ path: null, index: -1 });
  const wrapTimerRef = useRef(null);
  const cursorThrottleRef = useRef({ timerId: null, pending: null, lastSent: 0 });
  const symbolIndexRef = useRef({
    fileRef: null,
    content: null,
    result: null,
    pending: null,
  });
  const onFlowGutterClickRef = useRef(null);
  const onCtrlClickRef = useRef(null);
  const cursorReporterRef = useRef(null);

  const filesByPath = useMemo(() => {
    const map = new Map();
    for (const f of report?.files ?? []) {
      map.set(f.path, f);
    }
    return map;
  }, [report?.files]);

  const activeFile = useMemo(() => {
    if (!activePath) return null;
    return filesByPath.get(activePath) ?? null;
  }, [filesByPath, activePath]);

  const resolvedActiveSha256 = activeFile
    ? activeFile.sha256 || cachedActiveHash || null
    : null;

  const fileBookmarks = useMemo(() => {
    if (!activeFile || !Array.isArray(activeBookmarks) || activeBookmarks.length === 0) {
      return [];
    }
    return activeBookmarks.filter((bm) => bm.file === activeFile.path);
  }, [activeFile, activeBookmarks]);

  // Count duplicate basenames across openTabs for disambiguation
  const duplicateBasenames = useMemo(() => {
    const counts = new Map();
    for (const tab of openTabs) {
      const { basename } = getPathParts(tab.path);
      counts.set(basename, (counts.get(basename) ?? 0) + 1);
    }
    const dupes = new Set();
    for (const [name, count] of counts.entries()) {
      if (count > 1) dupes.add(name);
    }
    return dupes;
  }, [openTabs]);

  // Safe local horizontal tab scrolling (never calls scrollIntoView on ancestors)
  useEffect(() => {
    const strip = tabStripRef.current;
    const activeEl = activeTabRef.current;
    if (!strip || !activeEl) return;

    const elLeft = activeEl.offsetLeft;
    const elRight = elLeft + activeEl.offsetWidth;
    const viewLeft = strip.scrollLeft;
    const viewRight = viewLeft + strip.clientWidth;

    if (elLeft < viewLeft) {
      strip.scrollLeft = elLeft;
    } else if (elRight > viewRight) {
      strip.scrollLeft = elRight - strip.clientWidth;
    }
  }, [activePath, openTabs.length]);

  const activeFindings = useMemo(() => {
    if (!report || !activeFile) return [];
    return report.findings.filter((f) => f.file === activeFile.path);
  }, [report, activeFile]);

  const fileFlowTargetsByLine = useMemo(() => {
    const map = new Map();
    if (!report || !activeFile || activeFile.isBinary) return map;

    const targetPath = activeFile.path;
    const seenByLine = new Map();

    const addTarget = (lineNum, target) => {
      const safeLine = Math.max(
        1,
        Number.isFinite(Number(lineNum)) ? Math.trunc(Number(lineNum)) : 1
      );
      if (!seenByLine.has(safeLine)) {
        seenByLine.set(safeLine, new Set());
        map.set(safeLine, []);
      }
      const dedupeKey = `${target.kind}|${target.direction}|${target.targetFile}|${target.targetLine}|${target.key}|${target.channel}`;
      const seen = seenByLine.get(safeLine);
      if (seen.has(dedupeKey)) return;
      seen.add(dedupeKey);
      map.get(safeLine).push(target);
    };

    for (const chain of report.flowChains ?? []) {
      const h1 = chain.hop1;
      const h2 = chain.hop2;
      if (h1?.sender?.file === targetPath && h1?.receiver?.file) {
        addTarget(h1.sender.line, {
          kind: "chain",
          risk: chain.risk,
          channel: h1.channel,
          key: h1.key,
          targetFile: h1.receiver.file,
          targetLine: h1.receiver.line || 1,
          targetContext: h1.receiver.context || "UNKNOWN",
          route: chain.route,
          direction: "out",
          api: h1.receiver.api || "",
          endpointApi: h1.sender.api || "",
        });
      }
      if (h1?.receiver?.file === targetPath && h1?.sender?.file) {
        addTarget(h1.receiver.line, {
          kind: "chain",
          risk: chain.risk,
          channel: h1.channel,
          key: h1.key,
          targetFile: h1.sender.file,
          targetLine: h1.sender.line || 1,
          targetContext: h1.sender.context || "UNKNOWN",
          route: chain.route,
          direction: "in",
          api: h1.sender.api || "",
          endpointApi: h1.receiver.api || "",
        });
      }
      if (h2?.sender?.file === targetPath && h2?.receiver?.file) {
        addTarget(h2.sender.line, {
          kind: "chain",
          risk: chain.risk,
          channel: h2.channel,
          key: h2.key,
          targetFile: h2.receiver.file,
          targetLine: h2.receiver.line || 1,
          targetContext: h2.receiver.context || "UNKNOWN",
          route: chain.route,
          direction: "out",
          api: h2.receiver.api || "",
          endpointApi: h2.sender.api || "",
        });
      }
      if (h2?.receiver?.file === targetPath && h2?.sender?.file) {
        addTarget(h2.receiver.line, {
          kind: "chain",
          risk: chain.risk,
          channel: h2.channel,
          key: h2.key,
          targetFile: h2.sender.file,
          targetLine: h2.sender.line || 1,
          targetContext: h2.sender.context || "UNKNOWN",
          route: chain.route,
          direction: "in",
          api: h2.sender.api || "",
          endpointApi: h2.receiver.api || "",
        });
      }
    }

    for (const flow of report.flows ?? []) {
      const route = `${flow.sender?.context || "UNKNOWN"} -> ${flow.receiver?.context || "UNKNOWN"}`;
      if (flow.sender?.file === targetPath && flow.receiver?.file) {
        addTarget(flow.sender.line, {
          kind: "flow",
          risk: flow.risk,
          channel: flow.channel,
          key: flow.key,
          targetFile: flow.receiver.file,
          targetLine: flow.receiver.line || 1,
          targetContext: flow.receiver.context || "UNKNOWN",
          route,
          direction: "out",
          api: flow.receiver.api || "",
          endpointApi: flow.sender.api || "",
        });
      }
      if (flow.receiver?.file === targetPath && flow.sender?.file) {
        addTarget(flow.receiver.line, {
          kind: "flow",
          risk: flow.risk,
          channel: flow.channel,
          key: flow.key,
          targetFile: flow.sender.file,
          targetLine: flow.sender.line || 1,
          targetContext: flow.sender.context || "UNKNOWN",
          route,
          direction: "in",
          api: flow.sender.api || "",
          endpointApi: flow.receiver.api || "",
        });
      }
    }

    return map;
  }, [report, activeFile]);

  const sortedSinks = useMemo(() => {
    const raw = activeFile?.sinks ?? [];
    if (raw.length === 0) return [];
    return [...raw].sort((a, b) => {
      if (a.line !== b.line) return a.line - b.line;
      return (a.column ?? 0) - (b.column ?? 0);
    });
  }, [activeFile]);

  const filteredSinks = useMemo(
    () => sortedSinks.filter((s) => matchesSinkSeverity(s, sinkSeverityFilter)),
    [sortedSinks, sinkSeverityFilter]
  );

  const activeStepList =
    sinkSeverityFilter === "ALL" ? sortedSinks : filteredSinks;

  const groupedSinks = useMemo(() => {
    const map = new Map();
    for (const sink of filteredSinks) {
      const cat = sink.category || "OTHER";
      if (!map.has(cat)) map.set(cat, []);
      map.get(cat).push(sink);
    }

    const ordered = [];
    for (const cat of SINK_CATEGORY_ORDER) {
      if (map.has(cat)) {
        ordered.push({ category: cat, items: map.get(cat) });
        map.delete(cat);
      }
    }
    for (const [cat, items] of map.entries()) {
      ordered.push({ category: cat, items });
    }
    return ordered;
  }, [filteredSinks]);

  const sinkSeverityCounts = useMemo(() => {
    const counts = {
      ALL: sortedSinks.length,
      "CRITICAL/HIGH": 0,
      MEDIUM: 0,
      INFO: 0,
    };
    for (const s of sortedSinks) {
      if (
        s.severity === "CRITICAL" ||
        s.severity === "HIGH" ||
        s.category === "RHC/EVAL"
      ) {
        counts["CRITICAL/HIGH"] += 1;
      } else if (s.severity === "MEDIUM") {
        counts.MEDIUM += 1;
      } else {
        counts.INFO += 1;
      }
    }
    return counts;
  }, [sortedSinks]);

  const isOversizedText = Boolean(
    activeFile &&
      !activeFile.isBinary &&
      activeFile.skippedReason === "exceeds_single_text_limit"
  );
  const showCodeEditor = Boolean(
    activeFile && !activeFile.isBinary && !isOversizedText
  );

  const hasRawAlternative = Boolean(
    showCodeEditor &&
      activeFile.rawContent !== null &&
      activeFile.rawContent !== undefined &&
      activeFile.rawContent !== activeFile.content
  );

  const effectiveViewMode =
    activeViewMode === "raw" && hasRawAlternative ? "raw" : "canonical";

  const displayedContent = useMemo(() => {
    if (!showCodeEditor || !activeFile) return "";
    return effectiveViewMode === "raw"
      ? activeFile.rawContent ?? ""
      : activeFile.content ?? "";
  }, [showCodeEditor, activeFile, effectiveViewMode]);

  const ultraLongLine = useMemo(
    () => (showCodeEditor ? hasUltraLongLine(displayedContent, 4000) : false),
    [showCodeEditor, displayedContent]
  );

  const isLargeFileGuard = Boolean(
    showCodeEditor &&
      (displayedContent.length > LARGE_FILE_GUARD_BYTES || ultraLongLine)
  );

  const effectiveWordWrap = wordWrap && !ultraLongLine;

  const showFlowGutter = Boolean(
    showCodeEditor &&
      effectiveViewMode === "canonical" &&
      fileFlowTargetsByLine.size > 0
  );

  // Coalesce sinks, findings, bookmarks, and flow lines into 130 vertical buckets for the Risk-Tick Rail
  const riskTicks = useMemo(() => {
    if (!showCodeEditor || effectiveViewMode !== "canonical" || !activeFile) {
      return [];
    }

    const totalLines = countLinesFast(displayedContent);
    const buckets = new Map();

    const record = (rawLine, type, label) => {
      const line = clampLine(rawLine, totalLines);
      const bucket = Math.min(
        RISK_RAIL_BUCKETS - 1,
        Math.max(
          0,
          Math.floor(((line - 1) / Math.max(1, totalLines)) * RISK_RAIL_BUCKETS)
        )
      );
      const prio = RISK_TICK_PRIORITY[type] ?? 0;
      const existing = buckets.get(bucket);
      if (!existing || prio > existing.priority) {
        buckets.set(bucket, { bucket, line, type, label, priority: prio });
      }
    };

    for (const sink of activeFile.sinks ?? []) {
      const isCrit =
        sink.category === "RHC/EVAL" || sink.severity === "CRITICAL";
      record(
        sink.line,
        isCrit ? "critical" : "sink",
        `[${sink.category}] ${sink.label}`
      );
    }

    for (const finding of activeFindings) {
      const isCrit =
        finding.severity === "CRITICAL" || finding.severity === "HIGH";
      record(
        finding.line,
        isCrit ? "critical" : "sink",
        `[${finding.severity}] ${finding.ruleId}`
      );
    }

    for (const bm of fileBookmarks) {
      const preview = bm.note ? bm.note.slice(0, 48) : bm.tag;
      record(bm.line, "bookmark", `Note (${bm.tag}): ${preview}`);
    }

    for (const [lineNum, targets] of fileFlowTargetsByLine.entries()) {
      if (!targets || targets.length === 0) continue;
      const first = targets[0];
      record(
        lineNum,
        "flow",
        targets.length === 1
          ? `Flow -> ${first.targetFile}:L${first.targetLine}`
          : `${targets.length} cross-context links`
      );
    }

    return [...buckets.values()].sort((a, b) => a.bucket - b.bucket);
  }, [
    showCodeEditor,
    effectiveViewMode,
    activeFile,
    displayedContent,
    activeFindings,
    fileBookmarks,
    fileFlowTargetsByLine,
  ]);

  const showRiskTickRail = Boolean(
    showCodeEditor && effectiveViewMode === "canonical" && riskTicks.length > 0
  );

  const deobfSummary = useMemo(
    () => summarizeDeobfuscation(activeFile?.deobfuscationStats),
    [activeFile]
  );

  const isJs = Boolean(activeFile && JS_EXT_RE.test(activeFile.path));
  const isFormattableNonJs = Boolean(
    activeFile && FORMATTABLE_NON_JS_RE.test(activeFile.path)
  );
  const canIndexSymbols = Boolean(
    showCodeEditor &&
      effectiveViewMode === "canonical" &&
      isJs &&
      typeof activeFile?.content === "string" &&
      activeFile.content.length <= SYMBOL_INDEX_LIMITS.MAX_BYTES
  );
  const isSkippedTier3Js = Boolean(
    isJs &&
      showCodeEditor &&
      (activeFile.parseMode === "skipped-vendor" ||
        activeFile.parseMode === "skipped-noise" ||
        activeFile.parseMode === "skipped-size")
  );
  const isAnyFileBusy = busyFilePath !== null;
  const isActiveFileBusy = Boolean(
    activeFile && busyFilePath === activeFile.path
  );

  const showForceScanBtn = isSkippedTier3Js;
  const showFormatTier2OrNonJsBtn = Boolean(
    showCodeEditor &&
      !isSkippedTier3Js &&
      ((isJs &&
        activeFile.formatTier === "2" &&
        activeFile.normalizationMode === "none") ||
        (isFormattableNonJs && activeFile.normalizationMode === "none"))
  );
  const showDeepDeobfBtn = Boolean(
    showCodeEditor &&
      isJs &&
      !isSkippedTier3Js &&
      activeFile.normalizationMode !== "ast-astring" &&
      (activeFile.isMinified ||
        activeFile.isObfuscated ||
        activeFile.highEntropy ||
        activeFile.normalizationMode === "light-format" ||
        activeFile.forceScanned)
  );

  const showTempBookmarkNotice = useCallback((message) => {
    if (bookmarkNoticeTimerRef.current !== null) {
      clearTimeout(bookmarkNoticeTimerRef.current);
      bookmarkNoticeTimerRef.current = null;
    }
    setBookmarkNotice(message);
    bookmarkNoticeTimerRef.current = setTimeout(() => {
      bookmarkNoticeTimerRef.current = null;
      setBookmarkNotice(null);
    }, 3000);
  }, []);

  useEffect(() => {
    return () => {
      if (bookmarkNoticeTimerRef.current !== null) {
        clearTimeout(bookmarkNoticeTimerRef.current);
        bookmarkNoticeTimerRef.current = null;
      }
    };
  }, []);

  // Throttled (~80ms) cursor emitter for StatusBar (never stored in Zustand)
  const emitCursorHidden = useCallback(() => {
    const tracker = cursorThrottleRef.current;
    if (tracker.timerId !== null) {
      clearTimeout(tracker.timerId);
      tracker.timerId = null;
    }
    tracker.pending = null;
    window.dispatchEvent(
      new CustomEvent("charlotte:cursor-pos", {
        detail: { line: 1, col: 1, visible: false },
      })
    );
  }, []);

  const reportCursorFromView = useCallback((view, immediate = false) => {
    if (!view) return;
    const head = view.state.selection.main.head;
    const lineObj = view.state.doc.lineAt(head);
    const detail = {
      line: lineObj.number,
      col: head - lineObj.from + 1,
      visible: true,
    };

    const tracker = cursorThrottleRef.current;
    const now = performance.now();

    if (immediate || now - tracker.lastSent >= CURSOR_THROTTLE_MS) {
      if (tracker.timerId !== null) {
        clearTimeout(tracker.timerId);
        tracker.timerId = null;
      }
      tracker.pending = null;
      tracker.lastSent = now;
      window.dispatchEvent(
        new CustomEvent("charlotte:cursor-pos", { detail })
      );
      return;
    }

    tracker.pending = detail;
    if (tracker.timerId === null) {
      const remaining = Math.max(
        10,
        CURSOR_THROTTLE_MS - (now - tracker.lastSent)
      );
      tracker.timerId = setTimeout(() => {
        tracker.timerId = null;
        if (tracker.pending) {
          const toSend = tracker.pending;
          tracker.pending = null;
          tracker.lastSent = performance.now();
          window.dispatchEvent(
            new CustomEvent("charlotte:cursor-pos", { detail: toSend })
          );
        }
      }, remaining);
    }
  }, []);

  useEffect(() => {
    cursorReporterRef.current = (view) => reportCursorFromView(view, false);
  }, [reportCursorFromView]);

  useEffect(() => {
    if (!showCodeEditor) {
      emitCursorHidden();
    }
  }, [showCodeEditor, emitCursorHidden]);

  useEffect(() => {
    return () => {
      emitCursorHidden();
    };
  }, [emitCursorHidden]);

  const getCurrentCursorLine = useCallback(() => {
    const view = viewRef.current;
    if (!view) return 1;
    return view.state.doc.lineAt(view.state.selection.main.head).number;
  }, []);

  const getCurrentCursorLineText = useCallback((lineNum) => {
    const view = viewRef.current;
    if (!view) return "";
    const safeLine = clampLine(lineNum, view.state.doc.lines);
    return view.state.doc.line(safeLine).text;
  }, []);

  const openBookmarkComposerForCurrentLine = useCallback(() => {
    if (!showCodeEditor || !activeFile) return;

    if (effectiveViewMode === "raw") {
      setBookmarkComposer(null);
      showTempBookmarkNotice(
        "Switch to Formatted/Canonical view to bookmark lines."
      );
      return;
    }

    const line = getCurrentCursorLine();
    const existing = fileBookmarks.find((bm) => bm.line === line) ?? null;
    const liveSnippet = sanitizeLineSnippet(getCurrentCursorLineText(line));

    setBookmarkComposer((prev) => {
      if (prev && prev.file === activeFile.path && prev.line === line) {
        return null;
      }
      return {
        file: activeFile.path,
        line,
        existingId: existing?.id ?? null,
        tag: existing?.tag ?? "suspicious",
        note: existing?.note ?? "",
        snippet: liveSnippet || existing?.snippet || "",
        error: null,
      };
    });

    requestAnimationFrame(() => {
      bookmarkNoteInputRef.current?.focus();
    });
  }, [
    showCodeEditor,
    activeFile,
    effectiveViewMode,
    getCurrentCursorLine,
    getCurrentCursorLineText,
    fileBookmarks,
    showTempBookmarkNotice,
  ]);

  const handleSaveBookmark = useCallback(
    (e) => {
      if (e) e.preventDefault();
      if (!bookmarkComposer) return;

      const res = upsertBookmark({
        file: bookmarkComposer.file,
        line: bookmarkComposer.line,
        tag: bookmarkComposer.tag,
        note: bookmarkComposer.note,
        snippet: bookmarkComposer.snippet,
      });

      if (!res?.ok) {
        const msg =
          res?.reason === "limit_reached"
            ? "Reached the 100-bookmark cap for this package. Remove an old note first."
            : "Could not save bookmark for this line.";
        setBookmarkComposer((prev) => (prev ? { ...prev, error: msg } : null));
        return;
      }

      setBookmarkComposer(null);
      viewRef.current?.focus();
    },
    [bookmarkComposer, upsertBookmark]
  );

  const handleDeleteBookmark = useCallback(() => {
    if (!bookmarkComposer?.existingId) return;
    removeBookmark(bookmarkComposer.existingId);
    setBookmarkComposer(null);
    viewRef.current?.focus();
  }, [bookmarkComposer, removeBookmark]);

  const clearWrapNotice = () => {
    if (wrapTimerRef.current !== null) {
      clearTimeout(wrapTimerRef.current);
      wrapTimerRef.current = null;
    }
    setWrapNotice(null);
  };

  useEffect(() => {
    return () => {
      if (wrapTimerRef.current !== null) {
        clearTimeout(wrapTimerRef.current);
        wrapTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    setCopiedFile(false);
    setCopiedFileSha(false);
    setHashingFileSha(false);
    setSinksDrawerOpen(false);
    setSinkSeverityFilter("ALL");
    setDismissedLongLineBanner(false);
    setActiveSinkIndex(-1);
    setNavPopover(null);
    setBookmarkComposer(null);
    setBookmarkNotice(null);
    sinkStepCursorRef.current = { path: activePath, index: -1 };
    clearWrapNotice();
  }, [activePath]);

  useEffect(() => {
    setActiveSinkIndex(-1);
    sinkStepCursorRef.current = { path: activePath, index: -1 };
    clearWrapNotice();
  }, [sinkSeverityFilter]);

  useEffect(() => {
    setCopiedFile(false);
    setDismissedLongLineBanner(false);
    setNavPopover(null);
    setBookmarkComposer(null);
  }, [effectiveViewMode]);

  useEffect(() => {
    symbolIndexRef.current = {
      fileRef: activeFile,
      content: activeFile?.content ?? null,
      result: null,
      pending: null,
    };

    if (!canIndexSymbols || !activeFile) return undefined;

    const targetFile = activeFile;
    let cancelled = false;

    const promise = fetchFileSymbols(targetFile.path).then((result) => {
      if (cancelled || symbolIndexRef.current.fileRef !== targetFile) return null;
      symbolIndexRef.current.result = result;
      symbolIndexRef.current.pending = null;
      return result;
    });
    symbolIndexRef.current.pending = promise;

    return () => {
      cancelled = true;
    };
  }, [activeFile, canIndexSymbols, fetchFileSymbols]);

  const ensureSymbolIndex = useCallback(async () => {
    if (!canIndexSymbols || !activeFile) return null;
    const cache = symbolIndexRef.current;
    if (cache.fileRef === activeFile && cache.result) {
      return cache.result;
    }
    if (cache.fileRef === activeFile && cache.pending) {
      return cache.pending;
    }

    const targetFile = activeFile;
    const promise = fetchFileSymbols(targetFile.path).then((result) => {
      if (symbolIndexRef.current.fileRef !== targetFile) return null;
      symbolIndexRef.current.result = result;
      symbolIndexRef.current.pending = null;
      return result;
    });
    symbolIndexRef.current = {
      fileRef: targetFile,
      content: targetFile.content ?? null,
      result: null,
      pending: promise,
    };
    return promise;
  }, [canIndexSymbols, activeFile, fetchFileSymbols]);

  const jumpFromEditor = useCallback(
    (targetPath, targetLine) => {
      if (!activeFile) return;
      setNavPopover(null);
      jumpToLocation(targetPath, targetLine, {
        path: activeFile.path,
        line: getCurrentCursorLine(),
      });
    },
    [activeFile, getCurrentCursorLine, jumpToLocation]
  );

  const triggerFlowNavigation = useCallback(
    (targets, anchor, titleLine) => {
      if (!targets || targets.length === 0) return;
      const unique = getUniqueFlowLocations(targets);
      if (unique.length === 1) {
        jumpFromEditor(unique[0].targetFile, unique[0].targetLine);
        return;
      }
      setNavPopover({
        mode: "flows",
        title: `Cross-Context Links (L${titleLine})`,
        anchor,
        flows: targets,
      });
    },
    [jumpFromEditor]
  );

  useEffect(() => {
    onFlowGutterClickRef.current = (lineNum, anchor) => {
      if (!activeFile || effectiveViewMode !== "canonical") return;
      const targets = fileFlowTargetsByLine.get(lineNum) ?? [];
      triggerFlowNavigation(targets, anchor, lineNum);
    };
  }, [activeFile, effectiveViewMode, fileFlowTargetsByLine, triggerFlowNavigation]);

  useEffect(() => {
    const resolveAndNavigate = (symbolIndex, pos, lineNum, token, anchor) => {
      if (!activeFile) return false;

      const lineTargets = fileFlowTargetsByLine.get(lineNum) ?? [];
      const symbolHit =
        symbolIndex && symbolIndex.ok
          ? findSymbolAtOffset(symbolIndex, pos)
          : null;

      const isBridgeCallee =
        token?.type === "ident" && BRIDGE_API_CALLEES.has(token.text);
      const isMatchingMessageKey =
        token?.type === "string" &&
        lineTargets.some((t) => t.key && t.key !== "*" && t.key === token.text);

      if (lineTargets.length > 0 && (isBridgeCallee || isMatchingMessageKey)) {
        triggerFlowNavigation(lineTargets, anchor, lineNum);
        return true;
      }

      if (symbolHit && lineTargets.length > 0) {
        const wrapperPrefix = `${symbolHit.def.name} ->`;
        const wrapperFlows = lineTargets.filter(
          (t) =>
            typeof t.endpointApi === "string" &&
            t.endpointApi.includes(wrapperPrefix)
        );
        if (wrapperFlows.length > 0) {
          setNavPopover({
            mode: "wrapper",
            title: `${symbolHit.def.name} (Wrapper + Cross-Context)`,
            anchor,
            symbolHit,
            flows: wrapperFlows,
          });
          return true;
        }
      }

      if (symbolHit) {
        if (symbolHit.hitType === "ref") {
          jumpFromEditor(activeFile.path, symbolHit.def.line);
          return true;
        }
        setNavPopover({
          mode: "refs",
          title: `${symbolHit.def.name} (${symbolHit.def.kind})`,
          anchor,
          symbolHit,
        });
        return true;
      }

      if (lineTargets.length > 0) {
        triggerFlowNavigation(lineTargets, anchor, lineNum);
        return true;
      }

      return false;
    };

    onCtrlClickRef.current = (event, view) => {
      if (!activeFile || effectiveViewMode !== "canonical") return false;
      const pos = view.posAtCoords({ x: event.clientX, y: event.clientY });
      if (pos === null || pos === undefined) return false;

      const lineNum = view.state.doc.lineAt(pos).number;
      const token = extractTokenAtPos(view.state.doc, pos);
      const coords = view.coordsAtPos(pos) || {
        left: event.clientX,
        top: event.clientY,
        bottom: event.clientY + 18,
      };
      const anchor = {
        left: coords.left,
        top: coords.top,
        bottom: coords.bottom,
      };

      const cached =
        symbolIndexRef.current.fileRef === activeFile
          ? symbolIndexRef.current.result
          : null;

      if (cached || !canIndexSymbols) {
        const handled = resolveAndNavigate(cached, pos, lineNum, token, anchor);
        if (handled) {
          event.preventDefault();
          return true;
        }
        return false;
      }

      const targetFile = activeFile;
      ensureSymbolIndex().then((result) => {
        if (symbolIndexRef.current.fileRef !== targetFile) return;
        resolveAndNavigate(result, pos, lineNum, token, anchor);
      });
      return false;
    };
  }, [
    activeFile,
    effectiveViewMode,
    canIndexSymbols,
    fileFlowTargetsByLine,
    ensureSymbolIndex,
    jumpFromEditor,
    triggerFlowNavigation,
  ]);

  useEffect(() => {
    if (!navPopover) return undefined;

    const onPointerDown = (e) => {
      if (popoverRef.current && popoverRef.current.contains(e.target)) return;
      setNavPopover(null);
    };
    const onKeyDown = (e) => {
      if (e.key === "Escape") {
        setNavPopover(null);
      }
    };

    window.addEventListener("mousedown", onPointerDown, true);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown, true);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [navPopover]);

  const stepActiveSink = (delta) => {
    if (!activeFile || activeStepList.length === 0) return;

    const list = activeStepList;
    const len = list.length;
    let prevIdx =
      sinkStepCursorRef.current.path === activeFile.path
        ? sinkStepCursorRef.current.index
        : -1;

    if (prevIdx === -1 && jumpTarget && jumpTarget.path === activeFile.path) {
      prevIdx = list.findIndex((s) => s.line === jumpTarget.line);
    }

    let nextIdx;
    if (prevIdx < 0 || prevIdx >= len) {
      nextIdx = delta >= 0 ? 0 : len - 1;
    } else {
      nextIdx = (prevIdx + delta + len) % len;
    }

    const wrapped =
      len > 1 &&
      ((delta >= 0 && prevIdx === len - 1 && nextIdx === 0) ||
        (delta < 0 && prevIdx === 0 && nextIdx === len - 1));

    if (wrapped) {
      if (wrapTimerRef.current !== null) {
        clearTimeout(wrapTimerRef.current);
      }
      setWrapNotice("Wrapped");
      wrapTimerRef.current = setTimeout(() => {
        wrapTimerRef.current = null;
        setWrapNotice(null);
      }, 1200);
    } else {
      clearWrapNotice();
    }

    sinkStepCursorRef.current = { path: activeFile.path, index: nextIdx };
    setActiveSinkIndex(nextIdx);
    jumpFromEditor(activeFile.path, list[nextIdx].line);
  };

  useEffect(() => {
    const onStepSink = (e) => {
      const delta = e.detail?.delta === -1 ? -1 : 1;
      stepActiveSink(delta);
    };
    const onCloseOverlays = () => {
      setSinksDrawerOpen(false);
      setNavPopover(null);
      setBookmarkComposer(null);
    };
    const onJumpHistory = (e) => {
      if (!activeFile) return;
      const direction = e.detail?.direction;
      if (direction === "back") {
        if (e.detail) e.detail.handled = true;
        setNavPopover(null);
        navigateJumpBack(activeFile.path, getCurrentCursorLine());
      } else if (direction === "forward") {
        if (e.detail) e.detail.handled = true;
        setNavPopover(null);
        navigateJumpForward(activeFile.path, getCurrentCursorLine());
      }
    };
    const onToggleBookmark = () => {
      openBookmarkComposerForCurrentLine();
    };

    window.addEventListener("crx-wb:step-sink", onStepSink);
    window.addEventListener("crx-wb:close-overlays", onCloseOverlays);
    window.addEventListener("charlotte:jump-history", onJumpHistory);
    window.addEventListener("charlotte:toggle-bookmark", onToggleBookmark);
    return () => {
      window.removeEventListener("crx-wb:step-sink", onStepSink);
      window.removeEventListener("crx-wb:close-overlays", onCloseOverlays);
      window.removeEventListener("charlotte:jump-history", onJumpHistory);
      window.removeEventListener("charlotte:toggle-bookmark", onToggleBookmark);
    };
  }, [
    activeStepList,
    activeFile,
    jumpTarget,
    jumpFromEditor,
    navigateJumpBack,
    navigateJumpForward,
    getCurrentCursorLine,
    openBookmarkComposerForCurrentLine,
  ]);

  // Mount / destroy CodeMirror cleanly under React 19 StrictMode
  useEffect(() => {
    if (!showCodeEditor || !editorHostRef.current) return undefined;

    const st = useWorkbenchStore.getState();
    const view = new EditorView({
      state: createReadOnlyState(
        "",
        "",
        false,
        false,
        false,
        st.theme,
        st.editorIndentSize,
        st.editorFontSize,
        onCtrlClickRef,
        cursorReporterRef
      ),
      parent: editorHostRef.current,
    });
    viewRef.current = view;
    loadedDocRef.current = { file: null, viewMode: null };
    lastScrolledNonceRef.current = null;

    const onScroll = () => {
      setNavPopover(null);
    };
    view.scrollDOM.addEventListener("scroll", onScroll, { passive: true });

    return () => {
      view.scrollDOM.removeEventListener("scroll", onScroll);
      view.destroy();
      viewRef.current = null;
      loadedDocRef.current = { file: null, viewMode: null };
      lastScrolledNonceRef.current = null;
    };
  }, [showCodeEditor]);

  // Live theme swap via themeCompartment (zero EditorState remount)
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !showCodeEditor) return;
    view.dispatch({
      effects: themeCompartment.reconfigure(
        theme === "light" ? charlotteLightExtension : oneDark
      ),
    });
  }, [theme, showCodeEditor]);

  // Live offset-safe visual indent toggle (2 vs 4 spaces, zero EditorState remount)
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !showCodeEditor) return;
    view.dispatch({
      effects: indentCompartment.reconfigure(
        editorIndentSize === 4 ? fourSpaceVisualIndentPlugin : []
      ),
    });
  }, [editorIndentSize, showCodeEditor]);

  // Live font size swap (12 / 13 / 14px, zero EditorState remount)
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !showCodeEditor) return;
    view.dispatch({
      effects: fontSizeCompartment.reconfigure(
        buildFontSizeExtension(editorFontSize)
      ),
    });
  }, [editorFontSize, showCodeEditor]);

  // Synchronize document content, view mode, highlights, large-file guard, flow gutter, word-wrap, and jump scrolling
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !showCodeEditor || !activeFile) return;

    const needsDocReload =
      loadedDocRef.current.file !== activeFile ||
      loadedDocRef.current.viewMode !== effectiveViewMode;

    if (needsDocReload) {
      const st = useWorkbenchStore.getState();
      const nextState = createReadOnlyState(
        displayedContent,
        activeFile.path,
        effectiveWordWrap,
        showFlowGutter,
        isLargeFileGuard,
        st.theme,
        st.editorIndentSize,
        st.editorFontSize,
        onCtrlClickRef,
        cursorReporterRef
      );
      view.setState(nextState);
      loadedDocRef.current = { file: activeFile, viewMode: effectiveViewMode };
    }

    const isRawMode = effectiveViewMode === "raw";
    const isTargetForFile = Boolean(
      !isRawMode && jumpTarget && jumpTarget.path === activeFile.path
    );
    const jumpLine = isTargetForFile ? jumpTarget.line : null;

    if (!isTargetForFile) {
      lastScrolledNonceRef.current = null;
    }

    const shouldScrollToJump = Boolean(
      isTargetForFile &&
        jumpLine !== null &&
        jumpTarget.nonce !== lastScrolledNonceRef.current
    );

    const effects = [
      wrapCompartment.reconfigure(
        effectiveWordWrap ? EditorView.lineWrapping : []
      ),
      largeFileCompartment.reconfigure(
        buildLargeFileExtensions(isLargeFileGuard)
      ),
      flowGutterCompartment.reconfigure(
        showFlowGutter ? flowGutterExtension : []
      ),
      setFlowGutterEffect.of({
        lineMap: showFlowGutter ? fileFlowTargetsByLine : null,
        onClickRef: onFlowGutterClickRef,
      }),
      setHighlightsEffect.of(
        isRawMode
          ? { sinks: [], findings: [], jumpLine: null }
          : {
              sinks: activeFile.sinks ?? [],
              findings: activeFindings,
              jumpLine,
            }
      ),
    ];

    if (shouldScrollToJump) {
      const safeLine = clampLine(jumpLine, view.state.doc.lines);
      const pos = view.state.doc.line(safeLine).from;
      lastScrolledNonceRef.current = jumpTarget.nonce;
      effects.push(EditorView.scrollIntoView(pos, { y: "center" }));
      view.dispatch({
        selection: { anchor: pos },
        effects,
      });
      view.focus();
      reportCursorFromView(view, true);
    } else {
      view.dispatch({ effects });
      if (needsDocReload) {
        reportCursorFromView(view, true);
      }
    }
  }, [
    showCodeEditor,
    activeFile,
    activeFindings,
    displayedContent,
    effectiveViewMode,
    effectiveWordWrap,
    isLargeFileGuard,
    showFlowGutter,
    fileFlowTargetsByLine,
    jumpTarget,
    reportCursorFromView,
  ]);

  const handleOpenSearch = () => {
    if (viewRef.current) {
      openSearchPanel(viewRef.current);
      viewRef.current.focus();
    }
  };

  const handleCopyFile = async () => {
    if (!showCodeEditor) return;
    const ok = await copyTextSafe(displayedContent);
    if (ok) {
      setCopiedFile(true);
      setTimeout(() => setCopiedFile(false), 1400);
    }
  };

  const handleCopyOrComputeFileSha = async () => {
    if (!activeFile || hashingFileSha) return;
    let hash = resolvedActiveSha256;
    if (!hash) {
      setHashingFileSha(true);
      const res = await computeFileSha256(activeFile.path);
      setHashingFileSha(false);
      if (!res?.ok || !res.sha256) return;
      hash = res.sha256;
    }
    const ok = await copyTextSafe(hash);
    if (ok) {
      setCopiedFileSha(true);
      setTimeout(() => setCopiedFileSha(false), 1500);
    }
  };

  const jumpHistoryControls = (
    <div className="inline-flex shrink-0 items-center border-r border-wb-border bg-wb-chrome">
      <button
        type="button"
        disabled={jumpBackCount === 0}
        onClick={() => {
          setNavPopover(null);
          navigateJumpBack(activeFile?.path, getCurrentCursorLine());
        }}
        title="Jump Back (Alt+Left)"
        aria-label="Jump Back"
        className="flex h-full items-center px-1.5 text-wb-text-secondary transition hover:bg-wb-surface hover:text-wb-text disabled:cursor-not-allowed disabled:opacity-35"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
      </button>
      <button
        type="button"
        disabled={jumpForwardCount === 0}
        onClick={() => {
          setNavPopover(null);
          navigateJumpForward(activeFile?.path, getCurrentCursorLine());
        }}
        title="Jump Forward (Alt+Right)"
        aria-label="Jump Forward"
        className="flex h-full items-center border-l border-wb-border-subtle px-1.5 text-wb-text-secondary transition hover:bg-wb-surface hover:text-wb-text disabled:cursor-not-allowed disabled:opacity-35"
      >
        <ArrowRight className="h-3.5 w-3.5" />
      </button>
    </div>
  );

  const focusModeButton = (
    <button
      type="button"
      onClick={toggleCodeFocusMode}
      title={
        codeFocusMode
          ? "Exit Fullscreen Code View (Alt+Z)"
          : "Toggle Fullscreen Code View (Alt+Z)"
      }
      aria-label={
        codeFocusMode
          ? "Exit Fullscreen Code View"
          : "Toggle Fullscreen Code View"
      }
      className={
        codeFocusMode
          ? "inline-flex shrink-0 items-center gap-1 border-l border-wb-border bg-wb-accent px-2 font-mono text-[10px] font-semibold text-white transition-opacity hover:opacity-90"
          : "inline-flex shrink-0 items-center justify-center border-l border-wb-border bg-wb-chrome px-2 text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
      }
    >
      {codeFocusMode ? (
        <>
          <Minimize2 className="h-3 w-3" />
          <span>Exit (Alt+Z)</span>
        </>
      ) : (
        <Maximize2 className="h-3 w-3" />
      )}
    </button>
  );

  const tabBar = openTabs.length > 0 && (
    <div className="flex h-8 min-w-0 shrink-0 items-stretch border-b border-wb-border bg-wb-chrome">
      {jumpHistoryControls}

      <div
        ref={tabStripRef}
        className="relative flex min-w-0 flex-1 items-stretch overflow-x-auto"
      >
        {openTabs.map((tab) => {
          const isActive = tab.path === activePath;
          const { basename, parent } = getPathParts(tab.path);
          const showParent = Boolean(parent && duplicateBasenames.has(basename));
          return (
            <div
              key={tab.path}
              ref={isActive ? activeTabRef : null}
              role="tab"
              aria-selected={isActive}
              title={tab.path}
              onClick={() => setActivePath(tab.path)}
              onMouseDown={(e) => {
                if (e.button === 1) e.preventDefault();
              }}
              onAuxClick={(e) => {
                if (e.button === 1) {
                  e.preventDefault();
                  closeTab(tab.path);
                }
              }}
              className={`group relative flex max-w-[190px] shrink-0 cursor-pointer items-center gap-1 border-r border-wb-border-subtle px-2 text-[11px] select-none transition-colors ${
                isActive
                  ? "bg-wb-base text-wb-text"
                  : "bg-wb-chrome text-wb-text-secondary hover:bg-wb-panel hover:text-wb-text"
              }`}
            >
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 top-0 h-[2px] bg-wb-accent"
                />
              )}

              {getTabIcon(tab.path)}

              <span className="truncate font-mono">
                {showParent && (
                  <span className="text-wb-text-muted">{parent}/</span>
                )}
                <span className={isActive ? "font-semibold" : ""}>
                  {basename}
                </span>
              </span>

              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  togglePinTab(tab.path);
                }}
                title={tab.pinned ? "Unpin tab" : "Pin tab"}
                aria-label={tab.pinned ? "Unpin tab" : "Pin tab"}
                className={`ml-0.5 rounded p-0.5 transition-opacity ${
                  tab.pinned
                    ? "text-wb-accent-text opacity-100"
                    : "text-wb-text-muted opacity-0 group-hover:opacity-100 hover:bg-wb-surface hover:text-wb-text"
                }`}
              >
                <Pin className="h-2.5 w-2.5" />
              </button>

              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  closeTab(tab.path);
                }}
                title="Close tab (Alt+W)"
                aria-label={`Close ${basename}`}
                className="rounded p-0.5 text-wb-text-muted opacity-70 transition-colors hover:bg-wb-surface hover:text-wb-text hover:opacity-100"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          );
        })}
      </div>

      {openTabs.length > 1 && (
        <button
          type="button"
          onClick={() => closeOtherTabs(activePath || openTabs[0].path)}
          title="Close all unpinned tabs except the active tab"
          className="shrink-0 border-l border-wb-border bg-wb-chrome px-2 font-mono text-[10px] font-medium text-wb-text-secondary transition-colors hover:bg-wb-surface hover:text-wb-text"
        >
          Close Others
        </button>
      )}

      {focusModeButton}
    </div>
  );

  if (!activeFile) {
    return (
      <section className="relative flex min-h-0 min-w-0 w-full flex-1 flex-col overflow-hidden bg-wb-base">
        {tabBar || (
          <div className="flex h-8 shrink-0 items-stretch justify-end border-b border-wb-border bg-wb-chrome">
            {focusModeButton}
          </div>
        )}
        <div className="flex flex-1 flex-col items-center justify-center p-6 text-center text-xs text-wb-text-muted">
          <FileCode className="mb-2 h-8 w-8 text-wb-border" />
          <p>
            Select any file from the Package Explorer to inspect its source or
            metadata.
          </p>
        </div>
      </section>
    );
  }

  const breadcrumbSegments = activeFile.path.split("/");

  return (
    <section className="relative flex min-h-0 min-w-0 w-full flex-1 flex-col overflow-hidden bg-wb-base">
      {/* Open-File Tab Bar (max 15 tabs) + Jump History + Focus Toggle */}
      {tabBar}

      {/* Compact 2-Row Editor Header with Breadcrumbs */}
      <div className="min-w-0 shrink-0 border-b border-wb-border bg-wb-panel">
        {/* Row 1: Breadcrumb Path, Size, Parse Badge & Execution Contexts */}
        <div className="flex min-w-0 items-center gap-1.5 px-2.5 py-1">
          {openTabs.length === 0 && (
            <div className="inline-flex shrink-0 items-center overflow-hidden rounded border border-wb-border bg-wb-base">
              <button
                type="button"
                disabled={jumpBackCount === 0}
                onClick={() => {
                  setNavPopover(null);
                  navigateJumpBack(activeFile.path, getCurrentCursorLine());
                }}
                title="Jump Back (Alt+Left)"
                className="px-1.5 py-0.5 text-wb-text-secondary transition hover:bg-wb-surface hover:text-wb-text disabled:cursor-not-allowed disabled:opacity-35"
              >
                <ArrowLeft className="h-3 w-3" />
              </button>
              <button
                type="button"
                disabled={jumpForwardCount === 0}
                onClick={() => {
                  setNavPopover(null);
                  navigateJumpForward(activeFile.path, getCurrentCursorLine());
                }}
                title="Jump Forward (Alt+Right)"
                className="border-l border-wb-border px-1.5 py-0.5 text-wb-text-secondary transition hover:bg-wb-surface hover:text-wb-text disabled:cursor-not-allowed disabled:opacity-35"
              >
                <ArrowRight className="h-3 w-3" />
              </button>
            </div>
          )}

          {/* Breadcrumb Path */}
          <nav
            aria-label="Active file path"
            title={activeFile.path}
            className="flex min-w-0 flex-1 items-center gap-1 overflow-hidden font-mono text-[11px]"
          >
            {breadcrumbSegments.map((seg, idx) => {
              const isLast = idx === breadcrumbSegments.length - 1;
              return (
                <span
                  key={`${seg}-${idx}`}
                  className="inline-flex min-w-0 items-center gap-1"
                >
                  {idx > 0 && (
                    <span className="shrink-0 text-wb-text-muted">›</span>
                  )}
                  <span
                    className={
                      isLast
                        ? "truncate font-semibold text-wb-text"
                        : "truncate text-wb-text-secondary"
                    }
                  >
                    {seg}
                  </span>
                </span>
              );
            })}
          </nav>

          <span className="shrink-0 font-mono text-[10px] text-wb-text-muted">
            {activeFile.bytes < 1024
              ? `${activeFile.bytes} B`
              : `${(activeFile.bytes / 1024).toFixed(1)} KB`}
          </span>

          {!activeFile.isBinary && activeFile.parseMode !== "non-js" && (
            <span
              title={
                activeFile.formatTier && activeFile.formatTier !== "non-js"
                  ? `Parse mode: ${activeFile.parseMode} (Tier ${activeFile.formatTier})`
                  : `Parse mode: ${activeFile.parseMode}`
              }
              className={
                activeFile.parseMode === "strict"
                  ? "wb-badge-success shrink-0 rounded px-1.5 py-px font-mono text-[9px] font-bold uppercase"
                  : "wb-badge-medium shrink-0 rounded px-1.5 py-px font-mono text-[9px] font-bold uppercase"
              }
            >
              {activeFile.parseMode}
            </span>
          )}

          {deobfSummary && (
            <span
              title={deobfSummary.tooltip}
              className="wb-badge-purple inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-px font-mono text-[9px] font-bold"
            >
              <Sparkles className="h-2.5 w-2.5" />
              <span>Deobf {deobfSummary.total}</span>
            </span>
          )}

          {(activeFile.contexts ?? [])
            .filter((c) => c !== "UNKNOWN")
            .map((ctx) => (
              <span
                key={ctx}
                title={getContextTooltip(ctx)}
                className={`${getContextBadgeClass(ctx)} shrink-0 rounded px-1.5 py-px font-mono text-[9px] font-bold`}
              >
                {ctx}
              </span>
            ))}

          {openTabs.length === 0 && (
            <button
              type="button"
              onClick={toggleCodeFocusMode}
              title={
                codeFocusMode
                  ? "Exit Fullscreen Code View (Alt+Z)"
                  : "Toggle Fullscreen Code View (Alt+Z)"
              }
              className={
                codeFocusMode
                  ? "inline-flex shrink-0 items-center gap-1 rounded bg-wb-accent px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white"
                  : "inline-flex shrink-0 items-center rounded border border-wb-border bg-wb-surface p-1 text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
              }
            >
              {codeFocusMode ? (
                <>
                  <Minimize2 className="h-3 w-3" />
                  <span>Exit</span>
                </>
              ) : (
                <Maximize2 className="h-3 w-3" />
              )}
            </button>
          )}
        </div>

        {/* Row 2: Editor Actions & Analysis Controls */}
        {showCodeEditor && (
          <div className="flex min-w-0 flex-wrap items-center gap-1 border-t border-wb-border-subtle bg-wb-chrome/70 px-2.5 py-1">
            {/* Compact Sinks Drawer Trigger Badge */}
            {sortedSinks.length > 0 && (
              <div className="wb-badge-high inline-flex shrink-0 items-center overflow-hidden rounded">
                <button
                  type="button"
                  onClick={() => setSinksDrawerOpen((prev) => !prev)}
                  className={`inline-flex items-center gap-1 px-1.5 py-0.5 font-mono text-[10px] font-bold transition ${
                    sinksDrawerOpen
                      ? "bg-orange-600 text-white"
                      : "hover:bg-wb-surface/60"
                  }`}
                  title="Toggle category-grouped Sinks drawer"
                >
                  <Flame className="h-3 w-3" />
                  <span>
                    Sinks:{" "}
                    {activeSinkIndex >= 0 && activeStepList.length > 0
                      ? `${activeSinkIndex + 1}/${activeStepList.length}`
                      : activeStepList.length}
                  </span>
                  {wrapNotice && (
                    <span
                      className={`rounded px-1 text-[9px] font-semibold ${
                        sinksDrawerOpen
                          ? "bg-black/20 text-white"
                          : "wb-badge-medium"
                      }`}
                    >
                      {wrapNotice}
                    </span>
                  )}
                  {sinksDrawerOpen ? (
                    <ChevronUp className="h-3 w-3" />
                  ) : (
                    <ChevronDown className="h-3 w-3" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => stepActiveSink(-1)}
                  className="border-l border-current/25 px-1 py-0.5 hover:bg-wb-surface/60"
                  title="Previous sink ([)"
                >
                  <ChevronLeft className="h-3 w-3" />
                </button>
                <button
                  type="button"
                  onClick={() => stepActiveSink(1)}
                  className="border-l border-current/25 px-1 py-0.5 hover:bg-wb-surface/60"
                  title="Next sink (])"
                >
                  <ChevronRight className="h-3 w-3" />
                </button>
              </div>
            )}

            {/* Canonical Formatted vs Raw Original Toggle Pill */}
            {hasRawAlternative && (
              <div
                className="inline-flex shrink-0 overflow-hidden rounded border border-wb-border bg-wb-base text-[10px] font-semibold"
                role="group"
                aria-label="Source view mode"
              >
                <button
                  type="button"
                  onClick={() => setActiveViewMode("canonical")}
                  title={getFormattedModeLabel(activeFile.normalizationMode)}
                  className={`px-1.5 py-0.5 transition ${
                    effectiveViewMode === "canonical"
                      ? "bg-wb-accent text-white"
                      : "text-wb-text-secondary hover:bg-wb-surface hover:text-wb-text"
                  }`}
                >
                  Formatted
                </button>
                <button
                  type="button"
                  onClick={() => setActiveViewMode("raw")}
                  title="View untouched Raw Original source"
                  className={`border-l border-wb-border px-1.5 py-0.5 transition ${
                    effectiveViewMode === "raw"
                      ? "bg-amber-600 text-white"
                      : "text-wb-text-secondary hover:bg-wb-surface hover:text-wb-text"
                  }`}
                >
                  Raw
                </button>
              </div>
            )}

            {/* On-Demand Action Buttons */}
            {showForceScanBtn && (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => forceScanActiveFile(true)}
                className="wb-badge-medium inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold transition-opacity hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-50"
                title="Format if minified and run full Acorn AST scan on this skipped file"
              >
                {isActiveFileBusy ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <ScanSearch className="h-3 w-3" />
                )}
                <span>{isActiveFileBusy ? "Scanning..." : "Force AST"}</span>
              </button>
            )}

            {showFormatTier2OrNonJsBtn && (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => normalizeActiveFile(isJs ? "light" : "auto")}
                className="wb-badge-info inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold transition-opacity hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-50"
                title={
                  isJs
                    ? "Format large JS file with fast O(N) lexer formatter and re-index AST lines"
                    : "Pretty-print this file"
                }
              >
                {isActiveFileBusy ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <Wand2 className="h-3 w-3" />
                )}
                <span>{isActiveFileBusy ? "Formatting..." : "Format"}</span>
              </button>
            )}

            {showDeepDeobfBtn && (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => normalizeActiveFile("deep-ast")}
                className="wb-badge-purple inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold transition-opacity hover:opacity-85 disabled:cursor-not-allowed disabled:opacity-50"
                title="Run strict Acorn AST static deobfuscation (concats, escapes, atob, fromCharCode, props) + astring"
              >
                {isActiveFileBusy ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <Sparkles className="h-3 w-3" />
                )}
                <span>{isActiveFileBusy ? "Deobf..." : "Deep Deobf"}</span>
              </button>
            )}

            <div className="ml-auto flex shrink-0 items-center gap-1">
              <button
                type="button"
                onClick={openBookmarkComposerForCurrentLine}
                title="Bookmark / annotate current line (m)"
                aria-label="Bookmark current line"
                className={`inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium transition-colors ${
                  bookmarkComposer || fileBookmarks.length > 0
                    ? "wb-badge-purple hover:opacity-85"
                    : "border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                }`}
              >
                <Bookmark className="h-3 w-3" />
                <span>Bookmark</span>
                {fileBookmarks.length > 0 && (
                  <span className="rounded bg-black/15 px-1 font-mono text-[9px] font-bold">
                    {fileBookmarks.length}
                  </span>
                )}
              </button>

              <button
                type="button"
                disabled={hashingFileSha}
                onClick={handleCopyOrComputeFileSha}
                title={
                  resolvedActiveSha256
                    ? `SHA-256: ${resolvedActiveSha256} (click to copy)`
                    : "Compute & copy SHA-256 for this file"
                }
                aria-label="Copy or compute file SHA-256"
                className="inline-flex shrink-0 items-center gap-1 rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 font-mono text-[10px] font-medium text-wb-text-secondary transition-colors hover:bg-wb-elevated hover:text-wb-text disabled:cursor-not-allowed disabled:opacity-50"
              >
                {hashingFileSha ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : copiedFileSha ? (
                  <Check className="h-3 w-3 text-emerald-500" />
                ) : (
                  <Hash className="h-3 w-3" />
                )}
                <span>
                  {copiedFileSha
                    ? "Copied"
                    : resolvedActiveSha256
                      ? resolvedActiveSha256.slice(0, 8)
                      : "SHA"}
                </span>
              </button>

              <button
                type="button"
                onClick={toggleWordWrap}
                title={
                  ultraLongLine
                    ? "Wrapping paused on ultra-long lines (>4,000 chars); format file first"
                    : wordWrap
                      ? "Disable line wrapping"
                      : "Enable line wrapping"
                }
                className={`inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium transition ${
                  effectiveWordWrap
                    ? "wb-badge-info"
                    : ultraLongLine && wordWrap
                      ? "wb-badge-medium"
                      : "border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                }`}
              >
                <WrapText className="h-3 w-3" />
                <span>Wrap</span>
              </button>

              <button
                type="button"
                onClick={handleCopyFile}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 text-[10px] font-medium text-wb-text transition-colors hover:bg-wb-elevated"
                title={`Copy currently displayed ${effectiveViewMode === "raw" ? "raw" : "canonical"} file contents`}
              >
                {copiedFile ? (
                  <Check className="h-3 w-3 text-emerald-500" />
                ) : (
                  <Copy className="h-3 w-3 text-wb-text-secondary" />
                )}
                <span>{copiedFile ? "Copied" : "Copy"}</span>
              </button>

              <button
                type="button"
                onClick={handleOpenSearch}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 text-[10px] font-medium text-wb-text transition-colors hover:bg-wb-elevated"
                title="Search inside file (Ctrl+F)"
              >
                <Search className="h-3 w-3 text-wb-text-secondary" />
                <span>Find</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Inline Review Bookmark & Note Composer Bar */}
      {showCodeEditor && bookmarkComposer && (
        <form
          onSubmit={handleSaveBookmark}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              setBookmarkComposer(null);
              viewRef.current?.focus();
            } else if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
              e.preventDefault();
              handleSaveBookmark();
            }
          }}
          className="shrink-0 border-b border-wb-border bg-wb-panel px-2.5 py-2 text-xs"
        >
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-1.5 font-mono text-[11px]">
              <Bookmark className="h-3.5 w-3.5 shrink-0 text-purple-400" />
              <span className="font-semibold text-wb-text">
                {bookmarkComposer.existingId ? "Edit Note" : "Add Note"}
              </span>
              <span className="wb-badge-info rounded px-1.5 py-px text-[10px] font-bold">
                L{bookmarkComposer.line}
              </span>
              {bookmarkComposer.snippet && (
                <span
                  title={bookmarkComposer.snippet}
                  className="max-w-[320px] truncate text-[10px] text-wb-text-muted"
                >
                  {bookmarkComposer.snippet}
                </span>
              )}
            </div>

            <div className="flex shrink-0 items-center gap-1">
              {BOOKMARK_TAGS.map((tagOpt) => {
                const selected = bookmarkComposer.tag === tagOpt.id;
                return (
                  <button
                    key={tagOpt.id}
                    type="button"
                    onClick={() =>
                      setBookmarkComposer((prev) =>
                        prev ? { ...prev, tag: tagOpt.id } : null
                      )
                    }
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                      selected
                        ? tagOpt.activeClass
                        : "border border-wb-border bg-wb-surface text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                    }`}
                  >
                    {tagOpt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-start gap-1.5">
            <textarea
              ref={bookmarkNoteInputRef}
              rows={2}
              maxLength={MAX_NOTE_CHARS}
              value={bookmarkComposer.note}
              onChange={(e) =>
                setBookmarkComposer((prev) =>
                  prev ? { ...prev, note: e.target.value, error: null } : null
                )
              }
              placeholder="Analyst review note (Ctrl+Enter to save, Esc to cancel)..."
              className="min-w-0 flex-1 resize-y rounded border border-wb-border bg-wb-base px-2 py-1 font-mono text-[11px] text-wb-text placeholder-wb-text-muted outline-none focus:border-wb-accent"
            />

            <div className="flex shrink-0 flex-col gap-1">
              <button
                type="submit"
                className="rounded bg-wb-accent px-2.5 py-1 text-[11px] font-semibold text-white transition-opacity hover:opacity-90"
              >
                Save
              </button>
              <div className="flex items-center gap-1">
                {bookmarkComposer.existingId && (
                  <button
                    type="button"
                    onClick={handleDeleteBookmark}
                    title="Delete bookmark"
                    className="wb-badge-critical inline-flex items-center justify-center rounded px-1.5 py-0.5 text-[10px] font-semibold hover:opacity-85"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setBookmarkComposer(null);
                    viewRef.current?.focus();
                  }}
                  className="rounded border border-wb-border bg-wb-surface px-1.5 py-0.5 text-[10px] font-medium text-wb-text-secondary hover:bg-wb-elevated hover:text-wb-text"
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>

          {bookmarkComposer.error && (
            <div className="mt-1 font-mono text-[10px] text-wb-danger-text">
              {bookmarkComposer.error}
            </div>
          )}
        </form>
      )}

      {/* Bookmark Raw-Mode Guard Toast */}
      {bookmarkNotice && (
        <div className="wb-banner-warn flex shrink-0 items-center justify-between gap-2 border-x-0 border-t-0 px-2.5 py-1 text-[11px]">
          <span className="truncate">{bookmarkNotice}</span>
          <button
            type="button"
            onClick={() => setBookmarkNotice(null)}
            className="shrink-0 rounded p-0.5 transition-opacity hover:opacity-75"
            title="Dismiss notice"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Collapsible Category-Grouped Sinks Drawer */}
      {showCodeEditor && sinksDrawerOpen && sortedSinks.length > 0 && (
        <div className="shrink-0 border-b border-wb-border bg-wb-panel">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-wb-border-subtle bg-wb-chrome px-3 py-1.5">
            <div className="flex flex-wrap items-center gap-1">
              {["ALL", "CRITICAL/HIGH", "MEDIUM", "INFO"].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSinkSeverityFilter(sev)}
                  className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold transition ${
                    sinkSeverityFilter === sev
                      ? "bg-orange-600 text-white"
                      : "border border-wb-border bg-wb-surface text-wb-text-secondary hover:text-wb-text"
                  }`}
                >
                  {sev} ({sinkSeverityCounts[sev] ?? 0})
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 text-[10px] text-wb-text-secondary">
              <span className="font-mono font-semibold text-wb-accent-text">
                {activeSinkIndex >= 0 && activeStepList.length > 0
                  ? `${activeSinkIndex + 1} / ${activeStepList.length}`
                  : `0 / ${activeStepList.length}`}
              </span>
              <span className="font-mono">Step: [ / ]</span>
              <button
                type="button"
                onClick={() => setSinksDrawerOpen(false)}
                className="rounded p-0.5 text-wb-text-secondary hover:bg-wb-surface hover:text-wb-text"
                title="Close Sinks drawer (Esc)"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="max-h-56 overflow-auto px-3 py-2">
            {groupedSinks.length === 0 ? (
              <div className="py-3 text-center text-xs text-wb-text-muted">
                No sinks match &ldquo;{sinkSeverityFilter}&rdquo;.
              </div>
            ) : (
              groupedSinks.map(({ category, items }) => {
                const meta = SINK_CATEGORY_META[category] || {
                  label: category,
                  badge: "wb-badge-neutral",
                };
                return (
                  <div key={category} className="mb-2.5 last:mb-0">
                    <div className="mb-1 flex items-center gap-2">
                      <span
                        className={`${meta.badge} rounded px-1.5 py-0.5 font-mono text-[9px] font-bold`}
                      >
                        {category}
                      </span>
                      <span className="text-[11px] font-semibold text-wb-text">
                        {meta.label}
                      </span>
                      <span className="font-mono text-[10px] text-wb-text-muted">
                        ({items.length})
                      </span>
                    </div>

                    <div className="grid grid-cols-1 gap-1">
                      {items.map((sink, idx) => {
                        const cursorIdx = activeStepList.indexOf(sink);
                        const isActiveSink =
                          cursorIdx !== -1 && cursorIdx === activeSinkIndex;
                        return (
                          <button
                            key={`${category}-${sink.line}-${sink.column}-${idx}`}
                            type="button"
                            onClick={() => {
                              if (cursorIdx !== -1) {
                                sinkStepCursorRef.current = {
                                  path: activeFile.path,
                                  index: cursorIdx,
                                };
                                setActiveSinkIndex(cursorIdx);
                                clearWrapNotice();
                              }
                              jumpFromEditor(activeFile.path, sink.line);
                            }}
                            className={`flex w-full items-center gap-2 rounded border px-2 py-1 text-left font-mono text-[11px] transition ${
                              isActiveSink
                                ? "border-wb-accent bg-wb-accent-soft"
                                : "border-wb-border-subtle bg-wb-base hover:border-wb-accent/70 hover:bg-wb-surface/60"
                            }`}
                          >
                            <span className="w-12 shrink-0 font-bold text-wb-accent-text">
                              L{sink.line}
                            </span>
                            <span className="shrink-0 font-semibold text-wb-text">
                              {sink.label}
                            </span>
                            {sink.snippet && (
                              <span className="min-w-0 flex-1 truncate text-[10px] text-wb-text-secondary">
                                {sink.snippet}
                              </span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Raw Mode Notice Banner (single banner — suppresses redundant ultra-long-line banner) */}
      {showCodeEditor && effectiveViewMode === "raw" && (
        <div className="wb-banner-warn flex shrink-0 items-center justify-between gap-2 border-x-0 border-t-0 px-2.5 py-1 text-[11px]">
          <span className="truncate">
            Viewing <strong>Raw Original</strong> (AST highlights paused)
          </span>
          <button
            type="button"
            onClick={() => setActiveViewMode("canonical")}
            className="wb-badge-medium shrink-0 rounded px-2 py-0.5 text-[10px] font-semibold transition-opacity hover:opacity-85"
          >
            Return to {getFormattedModeLabel(activeFile.normalizationMode)}
          </button>
        </div>
      )}

      {/* Skipped Tier-3 AST Info Banner */}
      {isSkippedTier3Js && (
        <div className="wb-banner-warn flex shrink-0 items-center justify-between gap-2 border-x-0 border-t-0 px-2.5 py-1 text-[11px]">
          <span className="flex min-w-0 items-center gap-1.5">
            <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">
              Auto-AST scan skipped ({activeFile.parseMode}).
              {activeFile.hasTrojanApi
                ? ` Trojan check flagged: ${(activeFile.trojanMatches ?? []).join(", ")}.`
                : ""}
            </span>
          </span>
          <button
            type="button"
            disabled={isAnyFileBusy}
            onClick={() => forceScanActiveFile(true)}
            className="shrink-0 rounded bg-amber-600 px-2 py-0.5 text-[10px] font-bold text-white hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isActiveFileBusy ? "Scanning..." : "Force AST Scan"}
          </button>
        </div>
      )}

      {/* Ultra-Long Line Wrapping Guard Banner (suppressed in Raw mode to prevent stacked banners) */}
      {showCodeEditor &&
        effectiveViewMode !== "raw" &&
        ultraLongLine &&
        !dismissedLongLineBanner &&
        !isSkippedTier3Js && (
          <div className="wb-banner-warn flex shrink-0 items-center justify-between gap-2 border-x-0 border-t-0 px-2.5 py-1 text-[11px]">
            <span className="flex min-w-0 items-center gap-1.5">
              <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">
                {activeFile.normalizationMode === "ast-astring" ||
                (!isJs && activeFile.normalizationMode !== "none")
                  ? "Contains a >4,000-char literal/data line — wrapping stays paused for smooth scrolling."
                  : "Ultra-long minified line (>4,000 chars) detected — line wrapping is paused."}
              </span>
            </span>

            <div className="flex shrink-0 items-center gap-1.5">
              {activeFile.normalizationMode === "none" &&
              (isJs || isFormattableNonJs) ? (
                <button
                  type="button"
                  disabled={isAnyFileBusy}
                  onClick={() => normalizeActiveFile(isJs ? "light" : "auto")}
                  className="rounded bg-orange-600 px-2 py-0.5 text-[10px] font-bold text-white hover:bg-orange-500 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {isActiveFileBusy ? "Formatting..." : "Format File"}
                </button>
              ) : activeFile.normalizationMode === "light-format" && isJs ? (
                <button
                  type="button"
                  disabled={isAnyFileBusy}
                  onClick={() => normalizeActiveFile("deep-ast")}
                  className="rounded bg-violet-600 px-2 py-0.5 text-[10px] font-bold text-white hover:bg-violet-500 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {isActiveFileBusy ? "Deobfuscating..." : "Deep Deobf"}
                </button>
              ) : null}

              <button
                type="button"
                onClick={() => setDismissedLongLineBanner(true)}
                className="rounded p-0.5 transition-opacity hover:opacity-75"
                title="Dismiss banner for this file"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}

      {/* On-Demand Action Warning / Notice Banner */}
      {fileActionNotice && (
        <div className="wb-banner-info flex shrink-0 items-center justify-between gap-2 border-x-0 border-t-0 px-2.5 py-1 text-[11px]">
          <span className="truncate">{fileActionNotice}</span>
          <button
            type="button"
            onClick={clearFileActionNotice}
            className="shrink-0 rounded p-0.5 transition-opacity hover:opacity-75"
            title="Dismiss notice"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {activeFile.isBinary ? (
        <BinaryForensicCard file={activeFile} />
      ) : isOversizedText ? (
        <div className="flex flex-1 items-center justify-center p-6">
          <div className="wb-banner-warn max-w-md rounded-lg p-4 text-center text-xs">
            <TriangleAlert className="mx-auto mb-2 h-6 w-6" />
            <p className="font-semibold">
              Text file exceeded the 5 MB single-file safety cap
            </p>
            <p className="mt-1 opacity-85">
              {activeFile.path} ({formatBytesDetailed(activeFile.bytes)}) was
              skipped during archive inflation to keep browser memory stable.
            </p>
          </div>
        </div>
      ) : (
        <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
          <div
            ref={editorHostRef}
            className="min-h-0 min-w-0 flex-1 overflow-hidden"
          />
          {showRiskTickRail && (
            <div
              aria-label="Risk, bookmark, and flow overview rail"
              className="wb-risk-rail relative w-3 shrink-0 overflow-hidden select-none"
            >
              {riskTicks.map((tick) => (
                <button
                  key={tick.bucket}
                  type="button"
                  onClick={() => jumpFromEditor(activeFile.path, tick.line)}
                  title={`L${tick.line} · ${tick.label}`}
                  aria-label={`Jump to line ${tick.line}: ${tick.label}`}
                  style={{
                    top: `${(tick.bucket / RISK_RAIL_BUCKETS) * 100}%`,
                  }}
                  className={`wb-risk-tick wb-risk-tick-${tick.type}`}
                />
              ))}
            </div>
          )}
        </div>
      )}

      {/* Anchored Symbol / Cross-Context Navigation Popover */}
      {navPopover && (
        <div
          ref={popoverRef}
          style={computeAnchoredPopoverStyle(navPopover.anchor)}
          className="fixed z-50 overflow-hidden rounded-lg border border-wb-border bg-wb-elevated shadow-2xl"
        >
          <div className="flex items-center justify-between gap-2 border-b border-wb-border bg-wb-chrome px-2.5 py-1.5">
            <span className="truncate font-mono text-[11px] font-semibold text-wb-accent-text">
              {navPopover.title}
            </span>
            <button
              type="button"
              onClick={() => setNavPopover(null)}
              className="rounded p-0.5 text-wb-text-secondary hover:bg-wb-surface hover:text-wb-text"
              title="Close (Esc)"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="max-h-80 overflow-y-auto p-1.5 text-xs">
            {navPopover.mode === "wrapper" && navPopover.symbolHit && (
              <div className="mb-2">
                <div className="mb-1 px-1 text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                  Local Definition
                </div>
                <button
                  type="button"
                  onClick={() =>
                    jumpFromEditor(activeFile.path, navPopover.symbolHit.def.line)
                  }
                  className="flex w-full items-center gap-2 rounded border border-wb-border-subtle bg-wb-panel px-2 py-1 text-left font-mono text-[11px] hover:border-wb-accent hover:bg-wb-surface"
                >
                  <span className="w-11 shrink-0 font-bold text-wb-accent-text">
                    L{navPopover.symbolHit.def.line}
                  </span>
                  <span className="wb-badge-neutral shrink-0 rounded px-1 text-[9px]">
                    {navPopover.symbolHit.def.kind}
                  </span>
                  <span className="min-w-0 flex-1 truncate text-[10px] text-wb-text-secondary">
                    {navPopover.symbolHit.def.snippet}
                  </span>
                </button>
              </div>
            )}

            {navPopover.mode === "refs" && navPopover.symbolHit && (
              <div>
                {navPopover.symbolHit.refs.length === 0 ? (
                  <div className="px-2 py-2 font-mono text-[11px] text-wb-text-secondary">
                    Definition at L{navPopover.symbolHit.def.line} — 0 local
                    references
                  </div>
                ) : (
                  <>
                    <div className="mb-1 px-1 text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                      Local References ({navPopover.symbolHit.refs.length})
                    </div>
                    <div className="flex flex-col gap-1">
                      {navPopover.symbolHit.refs.map((ref, idx) => (
                        <button
                          key={`${ref.start}-${idx}`}
                          type="button"
                          onClick={() => jumpFromEditor(activeFile.path, ref.line)}
                          className="flex w-full items-center gap-1.5 rounded border border-wb-border-subtle bg-wb-panel px-2 py-1 text-left font-mono text-[11px] hover:border-wb-accent hover:bg-wb-surface"
                        >
                          <span className="w-11 shrink-0 font-bold text-wb-accent-text">
                            L{ref.line}
                          </span>
                          {ref.isWrite && (
                            <span className="wb-badge-medium shrink-0 rounded px-1 text-[9px] font-bold">
                              W
                            </span>
                          )}
                          <span className="min-w-0 flex-1 truncate text-[10px] text-wb-text-secondary">
                            {ref.snippet}
                          </span>
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </div>
            )}

            {(navPopover.mode === "flows" || navPopover.mode === "wrapper") &&
              Array.isArray(navPopover.flows) && (
                <div>
                  {navPopover.mode === "wrapper" && (
                    <div className="mb-1 px-1 text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                      Cross-Context Target(s) ({navPopover.flows.length})
                    </div>
                  )}
                  <div className="flex flex-col gap-1.5">
                    {navPopover.flows.map((flow, idx) => {
                      const riskClass =
                        RISK_BADGE_CLASSES[flow.risk] || "wb-badge-neutral";
                      const previewLines =
                        idx < FLOW_PREVIEW_COUNTERPART_LIMIT
                          ? extractTargetCodePreview(
                              filesByPath,
                              flow.targetFile,
                              flow.targetLine
                            )
                          : null;

                      return (
                        <button
                          key={`${flow.targetFile}-${flow.targetLine}-${idx}`}
                          type="button"
                          onClick={() =>
                            jumpFromEditor(flow.targetFile, flow.targetLine)
                          }
                          className="flex w-full flex-col gap-1 rounded border border-wb-border-subtle bg-wb-panel px-2 py-1.5 text-left hover:border-wb-accent hover:bg-wb-surface"
                        >
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`${riskClass} shrink-0 rounded px-1 py-px font-mono text-[9px] font-bold`}
                            >
                              {flow.kind === "chain"
                                ? `2-HOP ${flow.risk}`
                                : flow.risk}
                            </span>
                            <span className="truncate font-mono text-[11px] font-semibold text-wb-text">
                              {flow.targetFile}:L{flow.targetLine}
                            </span>
                            <span className="ml-auto shrink-0 font-mono text-[9px] text-wb-accent-text">
                              {flow.direction === "out" ? "→" : "←"}{" "}
                              {flow.targetContext}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 font-mono text-[10px] text-wb-text-secondary">
                            <span className="truncate">{flow.route}</span>
                            {flow.key && (
                              <span className="wb-badge-neutral shrink-0 rounded px-1 text-[9px]">
                                {flow.key}
                              </span>
                            )}
                          </div>
                          {previewLines && (
                            <div className="mt-0.5 w-full overflow-hidden rounded border border-wb-border-subtle bg-wb-base py-0.5 font-mono text-[10px] leading-tight">
                              {previewLines.map((row) => (
                                <div
                                  key={row.lineNum}
                                  className={`flex items-baseline gap-1.5 px-1.5 py-px ${
                                    row.isTarget
                                      ? "bg-wb-accent-soft text-wb-text font-semibold"
                                      : "text-wb-text-muted"
                                  }`}
                                >
                                  <span className="w-8 shrink-0 text-right text-[9px] opacity-75">
                                    {row.lineNum}
                                  </span>
                                  <span className="min-w-0 flex-1 truncate whitespace-pre">
                                    {row.text || " "}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
          </div>
        </div>
      )}
    </section>
  );
}