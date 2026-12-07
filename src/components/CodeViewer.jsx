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
  drawSelection,
  gutter,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { bracketMatching, foldGutter, foldKeymap } from "@codemirror/language";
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
} from "lucide-react";
import { hasUltraLongLine } from "../engine/astNormalizer.js";
import {
  SYMBOL_INDEX_LIMITS,
  findSymbolAtOffset,
} from "../engine/symbolIndexer.js";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";
import { getContextTooltip } from "../utils/contextMeta.js";

const JS_EXT_RE = /\.(js|mjs|cjs|jsx|ts|tsx)$/i;
const FORMATTABLE_NON_JS_RE = /\.(json|html?|css)$/i;
const SEARCH_COUNT_DEBOUNCE_THRESHOLD = 100_000;
const SEARCH_COUNT_DEBOUNCE_MS = 120;
const SEARCH_COUNT_CAP = 1000;
const POPOVER_WIDTH_PX = 360;
const POPOVER_FLIP_THRESHOLD_PX = 230;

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

const SINK_CATEGORY_ORDER = ["RHC/EVAL", "CHROME_API", "NETWORK", "DOM", "BRIDGE"];

const SINK_CATEGORY_META = {
  "RHC/EVAL": {
    label: "RHC / Dynamic Exec",
    badge: "border-red-800 bg-red-950/90 text-red-200",
    row: "border-red-900/60 hover:border-red-600/80 hover:bg-red-950/40",
  },
  CHROME_API: {
    label: "Privileged Chrome APIs",
    badge: "border-orange-800 bg-orange-950/90 text-orange-200",
    row: "border-orange-900/60 hover:border-orange-600/80 hover:bg-orange-950/35",
  },
  NETWORK: {
    label: "Network & Exfiltration",
    badge: "border-amber-800 bg-amber-950/90 text-amber-200",
    row: "border-amber-900/60 hover:border-amber-600/80 hover:bg-amber-950/35",
  },
  DOM: {
    label: "DOM / Cookies / Clipboard",
    badge: "border-yellow-800 bg-yellow-950/90 text-yellow-200",
    row: "border-yellow-900/60 hover:border-yellow-600/80 hover:bg-yellow-950/35",
  },
  BRIDGE: {
    label: "Cross-Context Bridges",
    badge: "border-sky-800 bg-sky-950/90 text-sky-200",
    row: "border-sky-900/60 hover:border-sky-600/80 hover:bg-sky-950/35",
  },
};

const RISK_BADGE_CLASSES = {
  CRITICAL: "border-red-700 bg-red-950/90 text-red-200",
  HIGH: "border-orange-700 bg-orange-950/90 text-orange-200",
  MEDIUM: "border-amber-700 bg-amber-950/90 text-amber-200",
  INFO: "border-sky-800 bg-sky-950/90 text-sky-200",
};

const setHighlightsEffect = StateEffect.define();
const setFlowGutterEffect = StateEffect.define();
const wrapCompartment = new Compartment();
const flowGutterCompartment = new Compartment();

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

/**
 * Custom CodeMirror 6 dark search panel built purely with document.createElement (zero innerHTML).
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
    "flex flex-wrap items-center gap-1.5 border-b border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-200";

  const input = document.createElement("input");
  input.type = "text";
  input.value = queryState.search || "";
  input.placeholder = "Find in file (Enter = next, Shift+Enter = prev)...";
  input.setAttribute("aria-label", "Find in file");
  input.setAttribute("main-field", "true");
  input.className =
    "min-w-[180px] flex-1 max-w-[340px] rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 placeholder-slate-500 outline-none focus:border-sky-500";

  const countBadge = document.createElement("span");
  countBadge.className =
    "min-w-[68px] text-center font-mono text-[11px] text-slate-400";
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
      "rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-200 hover:bg-slate-700";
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
        "rounded border border-sky-500 bg-sky-600 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-white transition";
    } else {
      btn.className =
        "rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-400 hover:bg-slate-700 hover:text-slate-200 transition";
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
        "min-w-[68px] text-center font-mono text-[11px] text-slate-500";
      countBadge.textContent = "0 / 0";
      return;
    }

    if (!currentQuery.valid) {
      input.classList.add("border-red-500");
      countBadge.className =
        "min-w-[84px] text-center font-mono text-[11px] font-semibold text-red-400";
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
          "min-w-[76px] text-center font-mono text-[11px] text-amber-300";
        if (activeIndex > 0) {
          countBadge.textContent = `${activeIndex} / ${SEARCH_COUNT_CAP}+`;
        } else if (sel.from > lastFrom) {
          countBadge.textContent = `>${SEARCH_COUNT_CAP} / ${SEARCH_COUNT_CAP}+`;
        } else {
          countBadge.textContent = `0 / ${SEARCH_COUNT_CAP}+`;
        }
      } else if (count === 0) {
        countBadge.className =
          "min-w-[68px] text-center font-mono text-[11px] text-red-300";
        countBadge.textContent = "0 / 0";
      } else {
        countBadge.className =
          "min-w-[68px] text-center font-mono text-[11px] text-sky-300";
        countBadge.textContent = `${activeIndex} / ${count}`;
      }
    } catch {
      countBadge.className =
        "min-w-[84px] text-center font-mono text-[11px] font-semibold text-red-400";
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
  dom.append(input, countBadge, caseBtn, regexBtn, wordBtn, prevBtn, nextBtn, closeBtn);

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
  const parsed = Number.isFinite(Number(rawLine)) ? Math.trunc(Number(rawLine)) : 1;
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
    builder.add(lineStart, lineStart, Decoration.line({ class: classes.join(" ") }));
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
    builder.add(lineStart, lineStart, new SinkGutterMarker(meta.isCritical, tooltip));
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
  ctrlClickHandlerRef
) {
  return EditorState.create({
    doc: content ?? "",
    extensions: [
      EditorState.readOnly.of(true),
      oneDark,
      lineNumbers(),
      sinkGutterExtension,
      flowGutterCompartment.of(enableFlowGutter ? flowGutterExtension : []),
      foldGutter(),
      drawSelection(),
      highlightActiveLine(),
      highlightActiveLineGutter(),
      bracketMatching(),
      highlightSelectionMatches(),
      search({ top: true, createPanel: createCustomSearchPanel }),
      keymap.of([...searchKeymap, ...foldKeymap, ...defaultKeymap]),
      wrapCompartment.of(enableWrap ? EditorView.lineWrapping : []),
      lineHighlightField,
      sinkGutterField,
      flowGutterField,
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

  // 1. Check if cursor sits inside a quoted string literal on this line
  const quoteRe = /(["'`])((?:\\.|(?!\1).)*)\1/g;
  let match;
  while ((match = quoteRe.exec(lineText)) !== null) {
    const startCol = match.index;
    const endCol = match.index + match[0].length;
    if (col >= startCol && col <= endCol) {
      return { type: "string", text: match[2], start: line.from + startCol, end: line.from + endCol };
    }
  }

  // 2. Otherwise extract identifier token at cursor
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
    return sink.severity === "CRITICAL" || sink.severity === "HIGH" || sink.category === "RHC/EVAL";
  }
  return sink.severity === filter;
}

function identifyMagicSignature(magicHex, isWasm) {
  if (isWasm || magicHex.startsWith("00 61 73 6D")) return "WebAssembly Binary Module (.wasm)";
  if (magicHex.startsWith("89 50 4E 47")) return "PNG Image";
  if (magicHex.startsWith("FF D8 FF")) return "JPEG Image";
  if (magicHex.startsWith("47 49 46 38")) return "GIF Image";
  if (magicHex.startsWith("52 49 46 46")) return "RIFF Container (WebP / WAV / AVI)";
  if (magicHex.startsWith("50 4B 03 04")) return "ZIP / Embedded Archive";
  if (magicHex.startsWith("25 50 44 46")) return "PDF Document";
  if (magicHex.startsWith("77 4F 46 32") || magicHex.startsWith("77 4F 46 46")) {
    return "WOFF / WOFF2 Font";
  }
  if (magicHex.startsWith("00 00 01 00")) return "ICO Icon";
  return magicHex ? "Unclassified Binary Blob" : "Magic bytes not extracted";
}

function formatBytesDetailed(bytes) {
  if (!Number.isFinite(bytes)) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB (${bytes.toLocaleString()} B)`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB (${bytes.toLocaleString()} B)`;
}

function BinaryForensicCard({ file }) {
  const ratio =
    file.bytes > 0 && file.compressedBytes > 0
      ? `${((file.compressedBytes / file.bytes) * 100).toFixed(1)}% of uncompressed`
      : "N/A";

  return (
    <div className="flex flex-1 items-start justify-center overflow-auto bg-slate-950 p-6">
      <div className="w-full max-w-2xl rounded-xl border border-slate-800 bg-slate-900 p-5">
        <div className="mb-4 flex items-center gap-3 border-b border-slate-800 pb-3">
          <div
            className={
              file.isWasm
                ? "flex h-10 w-10 items-center justify-center rounded-lg border border-fuchsia-700/80 bg-fuchsia-950 text-fuchsia-300"
                : "flex h-10 w-10 items-center justify-center rounded-lg border border-slate-700 bg-slate-800 text-slate-300"
            }
          >
            {file.isWasm ? <Cpu className="h-5 w-5" /> : <FileArchive className="h-5 w-5" />}
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className="truncate font-mono text-sm font-semibold text-slate-100">
                {file.path}
              </span>
              <span
                className={
                  file.isWasm
                    ? "rounded border border-fuchsia-700 bg-fuchsia-950 px-1.5 py-0.5 font-mono text-[10px] font-bold text-fuchsia-200"
                    : "rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] font-bold text-slate-300"
                }
              >
                {file.isWasm ? "WASM" : "BINARY"}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              {identifyMagicSignature(file.magicHex, file.isWasm)}
            </p>
          </div>
        </div>

        {file.isWasm && (
          <div className="mb-4 flex items-start gap-2 rounded-md border border-amber-800/80 bg-amber-950/60 p-3 text-xs text-amber-200">
            <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <span>
              Compiled WebAssembly payload detected. Inspect JS loaders invoking{" "}
              <span className="font-mono">WebAssembly.instantiate</span> or{" "}
              <span className="font-mono">instantiateStreaming</span> to verify host imports and
              data boundaries.
            </span>
          </div>
        )}

        <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
          <div className="rounded-md border border-slate-800 bg-slate-950/70 p-3">
            <dt className="text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
              Uncompressed Size
            </dt>
            <dd className="mt-1 font-mono text-slate-200">{formatBytesDetailed(file.bytes)}</dd>
          </div>

          <div className="rounded-md border border-slate-800 bg-slate-950/70 p-3">
            <dt className="text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
              Compressed Size
            </dt>
            <dd className="mt-1 font-mono text-slate-200">
              {formatBytesDetailed(file.compressedBytes)}{" "}
              <span className="text-slate-500">({ratio})</span>
            </dd>
          </div>

          <div className="rounded-md border border-slate-800 bg-slate-950/70 p-3">
            <dt className="text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
              WebAssembly Flag
            </dt>
            <dd className="mt-1 font-mono text-slate-200">
              {file.isWasm ? "true (WASM binary)" : "false"}
            </dd>
          </div>

          <div className="rounded-md border border-slate-800 bg-slate-950/70 p-3">
            <dt className="text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
              Skipped / Handling Reason
            </dt>
            <dd className="mt-1 font-mono text-slate-200">
              {file.skippedReason || "Binary inventoried (UTF-8 decode & XML code block skipped)"}
            </dd>
          </div>

          <div className="rounded-md border border-slate-800 bg-slate-950/70 p-3 sm:col-span-2">
            <dt className="text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
              First 16 Magic Bytes (Hex)
            </dt>
            <dd className="mt-1.5 rounded bg-slate-900 px-2.5 py-2 font-mono text-xs tracking-wider text-sky-300">
              {file.magicHex ||
                (file.skippedReason === "binary_magic_skipped_size"
                  ? "Magic bytes skipped (>256 KB binary — kept uninflated to save RAM)"
                  : "Not extracted (exceeded binary magic cap)")}
            </dd>
          </div>
        </dl>
      </div>
    </div>
  );
}

export default function CodeViewer() {
  const report = useWorkbenchStore((s) => s.report);
  const activePath = useWorkbenchStore((s) => s.activePath);
  const activeViewMode = useWorkbenchStore((s) => s.activeViewMode);
  const busyFilePath = useWorkbenchStore((s) => s.busyFilePath);
  const fileActionNotice = useWorkbenchStore((s) => s.fileActionNotice);
  const wordWrap = useWorkbenchStore((s) => s.wordWrap);
  const jumpTarget = useWorkbenchStore((s) => s.jumpTarget);
  const jumpBackCount = useWorkbenchStore((s) => s.jumpBackStack.length);
  const jumpForwardCount = useWorkbenchStore((s) => s.jumpForwardStack.length);

  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);
  const navigateJumpBack = useWorkbenchStore((s) => s.navigateJumpBack);
  const navigateJumpForward = useWorkbenchStore((s) => s.navigateJumpForward);
  const fetchFileSymbols = useWorkbenchStore((s) => s.fetchFileSymbols);
  const setActiveViewMode = useWorkbenchStore((s) => s.setActiveViewMode);
  const toggleWordWrap = useWorkbenchStore((s) => s.toggleWordWrap);
  const normalizeActiveFile = useWorkbenchStore((s) => s.normalizeActiveFile);
  const forceScanActiveFile = useWorkbenchStore((s) => s.forceScanActiveFile);
  const clearFileActionNotice = useWorkbenchStore((s) => s.clearFileActionNotice);

  const [copiedFile, setCopiedFile] = useState(false);
  const [sinksDrawerOpen, setSinksDrawerOpen] = useState(false);
  const [sinkSeverityFilter, setSinkSeverityFilter] = useState("ALL");
  const [dismissedLongLineBanner, setDismissedLongLineBanner] = useState(false);
  const [activeSinkIndex, setActiveSinkIndex] = useState(-1);
  const [wrapNotice, setWrapNotice] = useState(null);
  const [navPopover, setNavPopover] = useState(null);

  const editorHostRef = useRef(null);
  const popoverRef = useRef(null);
  const viewRef = useRef(null);
  const loadedDocRef = useRef({ file: null, viewMode: null });
  const lastScrolledNonceRef = useRef(null);
  const sinkStepCursorRef = useRef({ path: null, index: -1 });
  const wrapTimerRef = useRef(null);
  const symbolIndexRef = useRef({
    fileRef: null,
    content: null,
    result: null,
    pending: null,
  });
  const onFlowGutterClickRef = useRef(null);
  const onCtrlClickRef = useRef(null);

  const activeFile = useMemo(() => {
    if (!report || !activePath) return null;
    return report.files.find((f) => f.path === activePath) ?? null;
  }, [report, activePath]);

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

  const activeStepList = sinkSeverityFilter === "ALL" ? sortedSinks : filteredSinks;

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
    const counts = { ALL: sortedSinks.length, "CRITICAL/HIGH": 0, MEDIUM: 0, INFO: 0 };
    for (const s of sortedSinks) {
      if (s.severity === "CRITICAL" || s.severity === "HIGH" || s.category === "RHC/EVAL") {
        counts["CRITICAL/HIGH"] += 1;
      } else if (s.severity === "MEDIUM") {
        counts.MEDIUM += 1;
      } else {
        counts.INFO += 1;
      }
    }
    return counts;
  }, [sortedSinks]);

  const hasCriticalOrHighSink = sinkSeverityCounts["CRITICAL/HIGH"] > 0;

  const isOversizedText = Boolean(
    activeFile &&
      !activeFile.isBinary &&
      activeFile.skippedReason === "exceeds_single_text_limit"
  );
  const showCodeEditor = Boolean(activeFile && !activeFile.isBinary && !isOversizedText);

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

  const effectiveWordWrap = wordWrap && !ultraLongLine;

  const showFlowGutter = Boolean(
    showCodeEditor &&
      effectiveViewMode === "canonical" &&
      fileFlowTargetsByLine.size > 0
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
  const isActiveFileBusy = Boolean(activeFile && busyFilePath === activeFile.path);

  const showForceScanBtn = isSkippedTier3Js;
  const showFormatTier2OrNonJsBtn = Boolean(
    showCodeEditor &&
      !isSkippedTier3Js &&
      ((isJs && activeFile.formatTier === "2" && activeFile.normalizationMode === "none") ||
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

  const getCurrentCursorLine = useCallback(() => {
    const view = viewRef.current;
    if (!view) return 1;
    return view.state.doc.lineAt(view.state.selection.main.head).number;
  }, []);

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

  // Reset per-file drawer/copy/cursor/popover state when switching files
  useEffect(() => {
    setCopiedFile(false);
    setSinksDrawerOpen(false);
    setSinkSeverityFilter("ALL");
    setDismissedLongLineBanner(false);
    setActiveSinkIndex(-1);
    setNavPopover(null);
    sinkStepCursorRef.current = { path: activePath, index: -1 };
    clearWrapNotice();
  }, [activePath]);

  // Reset sink traversal cursor when severity filter changes
  useEffect(() => {
    setActiveSinkIndex(-1);
    sinkStepCursorRef.current = { path: activePath, index: -1 };
    clearWrapNotice();
  }, [sinkSeverityFilter]);

  useEffect(() => {
    setCopiedFile(false);
    setDismissedLongLineBanner(false);
    setNavPopover(null);
  }, [effectiveViewMode]);

  // Reset & gently pre-warm lazy symbol index on canonical JS open (<= 1.2 MB)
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

  // Keep latest Flow Gutter click handler wired to ref
  useEffect(() => {
    onFlowGutterClickRef.current = (lineNum, anchor) => {
      if (!activeFile || effectiveViewMode !== "canonical") return;
      const targets = fileFlowTargetsByLine.get(lineNum) ?? [];
      triggerFlowNavigation(targets, anchor, lineNum);
    };
  }, [activeFile, effectiveViewMode, fileFlowTargetsByLine, triggerFlowNavigation]);

  // Keep latest unified token-first Ctrl+Click / Cmd+Click handler wired to ref
  useEffect(() => {
    const resolveAndNavigate = (symbolIndex, pos, lineNum, token, anchor) => {
      if (!activeFile) return false;

      const lineTargets = fileFlowTargetsByLine.get(lineNum) ?? [];
      const symbolHit =
        symbolIndex && symbolIndex.ok ? findSymbolAtOffset(symbolIndex, pos) : null;

      // 1. Bridge API callee or matching non-wildcard message key -> Flow jump wins
      const isBridgeCallee =
        token?.type === "ident" && BRIDGE_API_CALLEES.has(token.text);
      const isMatchingMessageKey =
        token?.type === "string" &&
        lineTargets.some((t) => t.key && t.key !== "*" && t.key === token.text);

      if (lineTargets.length > 0 && (isBridgeCallee || isMatchingMessageKey)) {
        triggerFlowNavigation(lineTargets, anchor, lineNum);
        return true;
      }

      // 2. Local symbol AND custom message wrapper referencing `${def.name} ->` -> 2-section popover
      if (symbolHit && lineTargets.length > 0) {
        const wrapperPrefix = `${symbolHit.def.name} ->`;
        const wrapperFlows = lineTargets.filter(
          (t) => typeof t.endpointApi === "string" && t.endpointApi.includes(wrapperPrefix)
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

      // 3. Local symbol Go-to-Definition / Find References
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

      // 4. Fallback: no local symbol matched, but line has flow targets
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

      // Lazy fetch if user Ctrl+Clicks before pre-warm completes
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

  // Close popover on outside click or Escape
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

  // Step through currently filtered active file sinks (toolbar Prev/Next & `[` / `]`)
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

  // Listen for `[` / `]`, `Esc`, and `Alt+Left` / `Alt+Right` jump history events from App.jsx
  useEffect(() => {
    const onStepSink = (e) => {
      const delta = e.detail?.delta === -1 ? -1 : 1;
      stepActiveSink(delta);
    };
    const onCloseOverlays = () => {
      setSinksDrawerOpen(false);
      setNavPopover(null);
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

    window.addEventListener("crx-wb:step-sink", onStepSink);
    window.addEventListener("crx-wb:close-overlays", onCloseOverlays);
    window.addEventListener("charlotte:jump-history", onJumpHistory);
    return () => {
      window.removeEventListener("crx-wb:step-sink", onStepSink);
      window.removeEventListener("crx-wb:close-overlays", onCloseOverlays);
      window.removeEventListener("charlotte:jump-history", onJumpHistory);
    };
  }, [
    activeStepList,
    activeFile,
    jumpTarget,
    jumpFromEditor,
    navigateJumpBack,
    navigateJumpForward,
    getCurrentCursorLine,
  ]);

  // Mount / destroy CodeMirror cleanly under React 19 StrictMode
  useEffect(() => {
    if (!showCodeEditor || !editorHostRef.current) return undefined;

    const view = new EditorView({
      state: createReadOnlyState("", "", false, false, onCtrlClickRef),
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

  // Synchronize document content, view mode, highlights, flow gutter, word-wrap, and jump scrolling
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !showCodeEditor || !activeFile) return;

    const needsDocReload =
      loadedDocRef.current.file !== activeFile ||
      loadedDocRef.current.viewMode !== effectiveViewMode;

    if (needsDocReload) {
      const nextState = createReadOnlyState(
        displayedContent,
        activeFile.path,
        effectiveWordWrap,
        showFlowGutter,
        onCtrlClickRef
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
    } else {
      view.dispatch({ effects });
    }
  }, [
    showCodeEditor,
    activeFile,
    activeFindings,
    displayedContent,
    effectiveViewMode,
    effectiveWordWrap,
    showFlowGutter,
    fileFlowTargetsByLine,
    jumpTarget,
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

  if (!activeFile) {
    return (
      <section className="flex min-h-0 flex-col items-center justify-center bg-slate-950 p-6 text-center text-xs text-slate-500">
        <FileCode className="mb-2 h-8 w-8 text-slate-700" />
        <p>Select any file from the Package Explorer to inspect its source or metadata.</p>
      </section>
    );
  }

  return (
    <section className="relative flex min-h-0 flex-col bg-slate-950">
      {/* Clean 2-Row 1366px Editor Header */}
      <div className="shrink-0 border-b border-slate-800 bg-slate-900/90">
        {/* Row 1: Identity, Jump History & Execution Contexts */}
        <div className="flex items-center gap-1.5 px-3 py-1.5">
          <div className="inline-flex shrink-0 items-center overflow-hidden rounded border border-slate-700 bg-slate-950">
            <button
              type="button"
              disabled={jumpBackCount === 0}
              onClick={() => {
                setNavPopover(null);
                navigateJumpBack(activeFile.path, getCurrentCursorLine());
              }}
              title="Jump Back (Alt+Left)"
              className="px-1.5 py-0.5 text-slate-300 transition hover:bg-slate-800 hover:text-white disabled:cursor-not-allowed disabled:opacity-35"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              disabled={jumpForwardCount === 0}
              onClick={() => {
                setNavPopover(null);
                navigateJumpForward(activeFile.path, getCurrentCursorLine());
              }}
              title="Jump Forward (Alt+Right)"
              className="border-l border-slate-700 px-1.5 py-0.5 text-slate-300 transition hover:bg-slate-800 hover:text-white disabled:cursor-not-allowed disabled:opacity-35"
            >
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <span
            className="min-w-0 flex-1 truncate font-mono text-xs font-medium text-slate-100"
            title={activeFile.path}
          >
            {activeFile.path}
          </span>

          <span className="shrink-0 font-mono text-[10px] text-slate-400">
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
                  ? "shrink-0 rounded border border-emerald-800/80 bg-emerald-950/70 px-1.5 py-0.5 font-mono text-[9px] font-bold text-emerald-300 uppercase"
                  : "shrink-0 rounded border border-amber-700/80 bg-amber-950/70 px-1.5 py-0.5 font-mono text-[9px] font-bold text-amber-300 uppercase"
              }
            >
              {activeFile.parseMode}
            </span>
          )}

          {deobfSummary && (
            <span
              title={deobfSummary.tooltip}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-violet-700/80 bg-violet-950/80 px-1.5 py-0.5 font-mono text-[9px] font-bold text-violet-200"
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
                className="shrink-0 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[9px] font-bold text-sky-300"
              >
                {ctx}
              </span>
            ))}
        </div>

        {/* Row 2: Editor Actions & Analysis Controls */}
        {showCodeEditor && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-slate-800/80 bg-slate-950/40 px-3 py-1">
            {/* Compact Sinks Drawer Trigger Badge */}
            {sortedSinks.length > 0 && (
              <div className="inline-flex shrink-0 items-center overflow-hidden rounded border border-orange-800/90 bg-orange-950/70">
                <button
                  type="button"
                  onClick={() => setSinksDrawerOpen((prev) => !prev)}
                  className={`inline-flex items-center gap-1 px-2 py-0.5 font-mono text-[10px] font-bold transition ${
                    sinksDrawerOpen
                      ? "bg-orange-600 text-slate-950"
                      : hasCriticalOrHighSink
                        ? "text-orange-200 hover:bg-orange-900/70"
                        : "text-amber-200 hover:bg-orange-900/70"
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
                          ? "bg-slate-950/25 text-slate-950"
                          : "bg-amber-500/25 text-amber-200"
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
                  className="border-l border-orange-800/80 px-1 py-0.5 text-orange-200 hover:bg-orange-900/80"
                  title="Previous sink ([)"
                >
                  <ChevronLeft className="h-3 w-3" />
                </button>
                <button
                  type="button"
                  onClick={() => stepActiveSink(1)}
                  className="border-l border-orange-800/80 px-1 py-0.5 text-orange-200 hover:bg-orange-900/80"
                  title="Next sink (])"
                >
                  <ChevronRight className="h-3 w-3" />
                </button>
              </div>
            )}

            {/* Canonical Formatted vs Raw Original Toggle Pill */}
            {hasRawAlternative && (
              <div
                className="inline-flex shrink-0 overflow-hidden rounded border border-slate-700 bg-slate-950 text-[10px] font-semibold"
                role="group"
                aria-label="Source view mode"
              >
                <button
                  type="button"
                  onClick={() => setActiveViewMode("canonical")}
                  className={`px-2 py-0.5 transition ${
                    effectiveViewMode === "canonical"
                      ? "bg-sky-600 text-white"
                      : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                  }`}
                >
                  {getFormattedModeLabel(activeFile.normalizationMode)}
                </button>
                <button
                  type="button"
                  onClick={() => setActiveViewMode("raw")}
                  className={`border-l border-slate-700 px-2 py-0.5 transition ${
                    effectiveViewMode === "raw"
                      ? "bg-amber-600 text-slate-950"
                      : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                  }`}
                >
                  Raw Original
                </button>
              </div>
            )}

            {/* On-Demand Action Buttons */}
            {showForceScanBtn && (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => forceScanActiveFile(true)}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-amber-700 bg-amber-950/90 px-2 py-0.5 text-[11px] font-semibold text-amber-200 hover:bg-amber-900 disabled:cursor-not-allowed disabled:opacity-50"
                title="Format if minified and run full Acorn AST scan on this skipped file"
              >
                {isActiveFileBusy ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <ScanSearch className="h-3 w-3" />
                )}
                <span>{isActiveFileBusy ? "Scanning..." : "Force AST Scan"}</span>
              </button>
            )}

            {showFormatTier2OrNonJsBtn && (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => normalizeActiveFile(isJs ? "light" : "auto")}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-sky-700 bg-sky-950/90 px-2 py-0.5 text-[11px] font-semibold text-sky-200 hover:bg-sky-900 disabled:cursor-not-allowed disabled:opacity-50"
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
                <span>{isActiveFileBusy ? "Formatting..." : "Format File"}</span>
              </button>
            )}

            {showDeepDeobfBtn && (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => normalizeActiveFile("deep-ast")}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-violet-700 bg-violet-950/90 px-2 py-0.5 text-[11px] font-semibold text-violet-200 hover:bg-violet-900 disabled:cursor-not-allowed disabled:opacity-50"
                title="Run strict Acorn AST static deobfuscation (concats, escapes, atob, fromCharCode, props) + astring"
              >
                {isActiveFileBusy ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <Sparkles className="h-3 w-3" />
                )}
                <span>{isActiveFileBusy ? "Deobfuscating..." : "Deep Deobf"}</span>
              </button>
            )}

            <div className="ml-auto flex shrink-0 items-center gap-1.5">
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
                className={`inline-flex shrink-0 items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium transition ${
                  effectiveWordWrap
                    ? "border-sky-500 bg-sky-950 text-sky-200"
                    : ultraLongLine && wordWrap
                      ? "border-amber-800 bg-amber-950/50 text-amber-300"
                      : "border-slate-700 bg-slate-800 text-slate-300 hover:bg-slate-700"
                }`}
              >
                <WrapText className="h-3 w-3" />
                <span>Wrap</span>
              </button>

              <button
                type="button"
                onClick={handleCopyFile}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
                title={`Copy currently displayed ${effectiveViewMode === "raw" ? "raw" : "canonical"} file contents`}
              >
                {copiedFile ? (
                  <Check className="h-3 w-3 text-emerald-400" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                <span>{copiedFile ? "Copied" : "Copy File"}</span>
              </button>

              <button
                type="button"
                onClick={handleOpenSearch}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
                title="Search inside file (Ctrl+F)"
              >
                <Search className="h-3 w-3" />
                <span>Find</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Collapsible Category-Grouped Sinks Drawer */}
      {showCodeEditor && sinksDrawerOpen && sortedSinks.length > 0 && (
        <div className="shrink-0 border-b border-orange-900/80 bg-slate-900/95">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-950/60 px-3 py-1.5">
            <div className="flex flex-wrap items-center gap-1">
              {["ALL", "CRITICAL/HIGH", "MEDIUM", "INFO"].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSinkSeverityFilter(sev)}
                  className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold transition ${
                    sinkSeverityFilter === sev
                      ? "bg-orange-600 text-slate-950"
                      : "border border-slate-700 bg-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {sev} ({sinkSeverityCounts[sev] ?? 0})
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 text-[10px] text-slate-400">
              <span className="font-mono font-semibold text-sky-300">
                {activeSinkIndex >= 0 && activeStepList.length > 0
                  ? `${activeSinkIndex + 1} / ${activeStepList.length}`
                  : `0 / ${activeStepList.length}`}
              </span>
              <span className="font-mono">Step: [ / ]</span>
              <button
                type="button"
                onClick={() => setSinksDrawerOpen(false)}
                className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                title="Close Sinks drawer (Esc)"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="max-h-56 overflow-auto px-3 py-2">
            {groupedSinks.length === 0 ? (
              <div className="py-3 text-center text-xs text-slate-500">
                No sinks match &ldquo;{sinkSeverityFilter}&rdquo;.
              </div>
            ) : (
              groupedSinks.map(({ category, items }) => {
                const meta = SINK_CATEGORY_META[category] || {
                  label: category,
                  badge: "border-slate-700 bg-slate-800 text-slate-200",
                  row: "border-slate-800 hover:border-sky-600 hover:bg-slate-800/80",
                };
                return (
                  <div key={category} className="mb-2.5 last:mb-0">
                    <div className="mb-1 flex items-center gap-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold ${meta.badge}`}
                      >
                        {category}
                      </span>
                      <span className="text-[11px] font-semibold text-slate-300">
                        {meta.label}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">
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
                                ? "border-sky-500 bg-sky-950/60 ring-1 ring-sky-500/40"
                                : `bg-slate-950/70 ${meta.row}`
                            }`}
                          >
                            <span className="w-12 shrink-0 font-bold text-orange-300">
                              L{sink.line}
                            </span>
                            <span className="shrink-0 font-semibold text-slate-100">
                              {sink.label}
                            </span>
                            {sink.snippet && (
                              <span className="min-w-0 flex-1 truncate text-[10px] text-slate-400">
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

      {/* Raw Mode Notice Banner */}
      {showCodeEditor && effectiveViewMode === "raw" && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-amber-900/80 bg-amber-950/50 px-3 py-1 text-[11px] text-amber-200">
          <span>
            Viewing <strong>Raw Original (AST highlights paused)</strong> — clicking any sink,
            finding, or flow switches back to canonical formatted lines.
          </span>
          <button
            type="button"
            onClick={() => setActiveViewMode("canonical")}
            className="shrink-0 rounded border border-amber-700 bg-amber-900/70 px-2 py-0.5 text-[10px] font-semibold text-amber-100 hover:bg-amber-800"
          >
            Return to {getFormattedModeLabel(activeFile.normalizationMode)}
          </button>
        </div>
      )}

      {/* Skipped Tier-3 AST Info Banner */}
      {isSkippedTier3Js && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-amber-900/70 bg-amber-950/35 px-3 py-1.5 text-[11px] text-amber-200">
          <span className="flex items-center gap-1.5">
            <TriangleAlert className="h-3.5 w-3.5 shrink-0 text-amber-400" />
            <span>
              Auto-AST scan was skipped ({activeFile.parseMode}) to keep load fast.
              {activeFile.hasTrojanApi
                ? ` Trojan check flagged: ${(activeFile.trojanMatches ?? []).join(", ")}.`
                : ""}
            </span>
          </span>
          <button
            type="button"
            disabled={isAnyFileBusy}
            onClick={() => forceScanActiveFile(true)}
            className="shrink-0 rounded bg-amber-600 px-2.5 py-0.5 text-[10px] font-bold text-slate-950 hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isActiveFileBusy ? "Scanning..." : "Force AST Scan"}
          </button>
        </div>
      )}

      {/* Ultra-Long Line Wrapping Guard Banner */}
      {showCodeEditor && ultraLongLine && !dismissedLongLineBanner && !isSkippedTier3Js && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-orange-900/70 bg-orange-950/35 px-3 py-1.5 text-[11px] text-orange-200">
          <span className="flex items-center gap-1.5">
            <TriangleAlert className="h-3.5 w-3.5 shrink-0 text-orange-400" />
            <span>
              {effectiveViewMode === "canonical" &&
              (activeFile.normalizationMode === "ast-astring" ||
                (!isJs && activeFile.normalizationMode !== "none"))
                ? "Contains a >4,000-char literal/data line — wrapping stays paused for smooth scrolling."
                : "Ultra-long minified line (>4,000 chars) detected — line wrapping is paused to prevent editor lag."}
            </span>
          </span>

          <div className="flex shrink-0 items-center gap-1.5">
            {effectiveViewMode === "raw" ? (
              <button
                type="button"
                onClick={() => setActiveViewMode("canonical")}
                className="rounded border border-orange-700 bg-orange-900/70 px-2 py-0.5 text-[10px] font-semibold text-orange-100 hover:bg-orange-800"
              >
                Switch to Formatted
              </button>
            ) : activeFile.normalizationMode === "none" && (isJs || isFormattableNonJs) ? (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => normalizeActiveFile(isJs ? "light" : "auto")}
                className="rounded bg-orange-600 px-2.5 py-0.5 text-[10px] font-bold text-white hover:bg-orange-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isActiveFileBusy ? "Formatting..." : "Format File"}
              </button>
            ) : activeFile.normalizationMode === "light-format" && isJs ? (
              <button
                type="button"
                disabled={isAnyFileBusy}
                onClick={() => normalizeActiveFile("deep-ast")}
                className="rounded bg-violet-600 px-2.5 py-0.5 text-[10px] font-bold text-white hover:bg-violet-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isActiveFileBusy ? "Deobfuscating..." : "Deep Deobf"}
              </button>
            ) : null}

            <button
              type="button"
              onClick={() => setDismissedLongLineBanner(true)}
              className="rounded p-0.5 text-orange-300 hover:bg-orange-900/70 hover:text-white"
              title="Dismiss banner for this file"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* On-Demand Action Warning / Notice Banner */}
      {fileActionNotice && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-sky-900/80 bg-sky-950/50 px-3 py-1.5 text-[11px] text-sky-200">
          <span>{fileActionNotice}</span>
          <button
            type="button"
            onClick={clearFileActionNotice}
            className="shrink-0 rounded p-0.5 text-sky-300 hover:bg-sky-900/70 hover:text-white"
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
          <div className="max-w-md rounded-lg border border-amber-800/80 bg-amber-950/40 p-4 text-center text-xs text-amber-200">
            <TriangleAlert className="mx-auto mb-2 h-6 w-6 text-amber-400" />
            <p className="font-semibold">Text file exceeded the 5 MB single-file safety cap</p>
            <p className="mt-1 text-amber-300/80">
              {activeFile.path} ({formatBytesDetailed(activeFile.bytes)}) was skipped during archive
              inflation to keep browser memory stable.
            </p>
          </div>
        </div>
      ) : (
        <div ref={editorHostRef} className="min-h-0 flex-1 overflow-hidden" />
      )}

      {/* Anchored Symbol / Cross-Context Navigation Popover */}
      {navPopover && (
        <div
          ref={popoverRef}
          style={computeAnchoredPopoverStyle(navPopover.anchor)}
          className="fixed z-50 overflow-hidden rounded-lg border border-slate-700 bg-slate-900 shadow-2xl"
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-950/80 px-2.5 py-1.5">
            <span className="truncate font-mono text-[11px] font-semibold text-sky-300">
              {navPopover.title}
            </span>
            <button
              type="button"
              onClick={() => setNavPopover(null)}
              className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              title="Close (Esc)"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="max-h-60 overflow-auto p-1.5 text-xs">
            {/* Local Definition Section (for wrapper 2-section popover) */}
            {navPopover.mode === "wrapper" && navPopover.symbolHit && (
              <div className="mb-2">
                <div className="mb-1 px-1 text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                  Local Definition
                </div>
                <button
                  type="button"
                  onClick={() =>
                    jumpFromEditor(activeFile.path, navPopover.symbolHit.def.line)
                  }
                  className="flex w-full items-center gap-2 rounded border border-slate-800 bg-slate-950/70 px-2 py-1 text-left font-mono text-[11px] hover:border-sky-600 hover:bg-slate-800"
                >
                  <span className="w-11 shrink-0 font-bold text-sky-300">
                    L{navPopover.symbolHit.def.line}
                  </span>
                  <span className="shrink-0 rounded border border-slate-700 bg-slate-800 px-1 text-[9px] text-slate-300">
                    {navPopover.symbolHit.def.kind}
                  </span>
                  <span className="min-w-0 flex-1 truncate text-[10px] text-slate-300">
                    {navPopover.symbolHit.def.snippet}
                  </span>
                </button>
              </div>
            )}

            {/* References List (for Ctrl+Click on definition) */}
            {navPopover.mode === "refs" && navPopover.symbolHit && (
              <div>
                {navPopover.symbolHit.refs.length === 0 ? (
                  <div className="px-2 py-2 font-mono text-[11px] text-slate-400">
                    Definition at L{navPopover.symbolHit.def.line} — 0 local references
                  </div>
                ) : (
                  <>
                    <div className="mb-1 px-1 text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                      Local References ({navPopover.symbolHit.refs.length})
                    </div>
                    <div className="flex flex-col gap-1">
                      {navPopover.symbolHit.refs.map((ref, idx) => (
                        <button
                          key={`${ref.start}-${idx}`}
                          type="button"
                          onClick={() => jumpFromEditor(activeFile.path, ref.line)}
                          className="flex w-full items-center gap-1.5 rounded border border-slate-800 bg-slate-950/70 px-2 py-1 text-left font-mono text-[11px] hover:border-sky-600 hover:bg-slate-800"
                        >
                          <span className="w-11 shrink-0 font-bold text-sky-300">
                            L{ref.line}
                          </span>
                          {ref.isWrite && (
                            <span className="shrink-0 rounded border border-amber-700 bg-amber-950 px-1 text-[9px] font-bold text-amber-300">
                              W
                            </span>
                          )}
                          <span className="min-w-0 flex-1 truncate text-[10px] text-slate-300">
                            {ref.snippet}
                          </span>
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </div>
            )}

            {/* Cross-Context Targets Section (flows or wrapper 2nd section) */}
            {(navPopover.mode === "flows" || navPopover.mode === "wrapper") &&
              Array.isArray(navPopover.flows) && (
                <div>
                  {navPopover.mode === "wrapper" && (
                    <div className="mb-1 px-1 text-[10px] font-semibold tracking-wider text-slate-400 uppercase">
                      Cross-Context Target(s) ({navPopover.flows.length})
                    </div>
                  )}
                  <div className="flex flex-col gap-1">
                    {navPopover.flows.map((flow, idx) => {
                      const riskClass =
                        RISK_BADGE_CLASSES[flow.risk] ||
                        "border-slate-700 bg-slate-800 text-slate-200";
                      return (
                        <button
                          key={`${flow.targetFile}-${flow.targetLine}-${idx}`}
                          type="button"
                          onClick={() =>
                            jumpFromEditor(flow.targetFile, flow.targetLine)
                          }
                          className="flex w-full flex-col gap-0.5 rounded border border-slate-800 bg-slate-950/70 px-2 py-1.5 text-left hover:border-cyan-500/80 hover:bg-slate-800"
                        >
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`shrink-0 rounded border px-1 py-0.2 font-mono text-[9px] font-bold ${riskClass}`}
                            >
                              {flow.kind === "chain" ? `2-HOP ${flow.risk}` : flow.risk}
                            </span>
                            <span className="truncate font-mono text-[11px] font-semibold text-slate-100">
                              {flow.targetFile}:L{flow.targetLine}
                            </span>
                            <span className="ml-auto shrink-0 font-mono text-[9px] text-cyan-300">
                              {flow.direction === "out" ? "→" : "←"} {flow.targetContext}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 font-mono text-[10px] text-slate-400">
                            <span className="truncate">{flow.route}</span>
                            {flow.key && (
                              <span className="shrink-0 rounded bg-slate-800 px-1 text-[9px] text-slate-300">
                                {flow.key}
                              </span>
                            )}
                          </div>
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