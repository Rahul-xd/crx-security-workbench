import { useEffect, useMemo, useRef, useState } from "react";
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
  Flame,
} from "lucide-react";
import { hasUltraLongLine } from "../engine/astNormalizer.js";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";
import { getContextTooltip } from "../utils/contextMeta.js";

const JS_EXT_RE = /\.(js|mjs|cjs)$/i;
const FORMATTABLE_NON_JS_RE = /\.(json|html?|css)$/i;
const SEARCH_COUNT_DEBOUNCE_THRESHOLD = 100_000;
const SEARCH_COUNT_DEBOUNCE_MS = 120;
const SEARCH_COUNT_CAP = 1000;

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

const setHighlightsEffect = StateEffect.define();
const wrapCompartment = new Compartment();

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

const sinkGutterExtension = gutter({
  class: "cm-sink-gutter-col",
  markers: (view) => view.state.field(sinkGutterField),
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

function createReadOnlyState(content, filePath, enableWrap) {
  return EditorState.create({
    doc: content ?? "",
    extensions: [
      EditorState.readOnly.of(true),
      oneDark,
      lineNumbers(),
      sinkGutterExtension,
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
      getLanguageExtension(filePath),
    ],
  });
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
  const jumpToLocation = useWorkbenchStore((s) => s.jumpToLocation);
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

  const editorHostRef = useRef(null);
  const viewRef = useRef(null);
  const loadedDocRef = useRef({ file: null, viewMode: null });
  const lastScrolledNonceRef = useRef(null);
  const sinkStepCursorRef = useRef({ path: null, index: -1 });
  const wrapTimerRef = useRef(null);

  const activeFile = useMemo(() => {
    if (!report || !activePath) return null;
    return report.files.find((f) => f.path === activePath) ?? null;
  }, [report, activePath]);

  const activeFindings = useMemo(() => {
    if (!report || !activeFile) return [];
    return report.findings.filter((f) => f.file === activeFile.path);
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

  const deobfSummary = useMemo(
    () => summarizeDeobfuscation(activeFile?.deobfuscationStats),
    [activeFile]
  );

  const isJs = Boolean(activeFile && JS_EXT_RE.test(activeFile.path));
  const isFormattableNonJs = Boolean(
    activeFile && FORMATTABLE_NON_JS_RE.test(activeFile.path)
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

  // Reset per-file drawer/copy/cursor state when switching files
  useEffect(() => {
    setCopiedFile(false);
    setSinksDrawerOpen(false);
    setSinkSeverityFilter("ALL");
    setDismissedLongLineBanner(false);
    setActiveSinkIndex(-1);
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
  }, [effectiveViewMode]);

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
    jumpToLocation(activeFile.path, list[nextIdx].line);
  };

  // Listen for `[` / `]` sink-stepping and `Esc` close-overlay events from App.jsx
  useEffect(() => {
    const onStepSink = (e) => {
      const delta = e.detail?.delta === -1 ? -1 : 1;
      stepActiveSink(delta);
    };
    const onCloseOverlays = () => {
      setSinksDrawerOpen(false);
    };

    window.addEventListener("crx-wb:step-sink", onStepSink);
    window.addEventListener("crx-wb:close-overlays", onCloseOverlays);
    return () => {
      window.removeEventListener("crx-wb:step-sink", onStepSink);
      window.removeEventListener("crx-wb:close-overlays", onCloseOverlays);
    };
  }, [activeStepList, activeFile, jumpTarget, jumpToLocation]);

  // Mount / destroy CodeMirror cleanly under React 19 StrictMode
  useEffect(() => {
    if (!showCodeEditor || !editorHostRef.current) return undefined;

    const view = new EditorView({
      state: createReadOnlyState("", "", false),
      parent: editorHostRef.current,
    });
    viewRef.current = view;
    loadedDocRef.current = { file: null, viewMode: null };
    lastScrolledNonceRef.current = null;

    return () => {
      view.destroy();
      viewRef.current = null;
      loadedDocRef.current = { file: null, viewMode: null };
      lastScrolledNonceRef.current = null;
    };
  }, [showCodeEditor]);

  // Synchronize document content, view mode, highlights, word-wrap compartment, and jump scrolling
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
        effectiveWordWrap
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
    <section className="flex min-h-0 flex-col bg-slate-950">
      {/* Primary Editor Header Bar */}
      <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-slate-800 bg-slate-900/90 px-3 py-1.5">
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

        {/* Compact Sinks Drawer Trigger Badge */}
        {showCodeEditor && sortedSinks.length > 0 && (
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
            className="inline-flex shrink-0 items-center gap-1 rounded border border-amber-700 bg-amber-950/90 px-2 py-1 text-[11px] font-semibold text-amber-200 hover:bg-amber-900 disabled:cursor-not-allowed disabled:opacity-50"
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
            className="inline-flex shrink-0 items-center gap-1 rounded border border-sky-700 bg-sky-950/90 px-2 py-1 text-[11px] font-semibold text-sky-200 hover:bg-sky-900 disabled:cursor-not-allowed disabled:opacity-50"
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
            className="inline-flex shrink-0 items-center gap-1 rounded border border-violet-700 bg-violet-950/90 px-2 py-1 text-[11px] font-semibold text-violet-200 hover:bg-violet-900 disabled:cursor-not-allowed disabled:opacity-50"
            title="Run strict Acorn AST static deobfuscation (concats, escapes, atob, fromCharCode, props) + astring"
          >
            {isActiveFileBusy ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <Sparkles className="h-3 w-3" />
            )}
            <span>{isActiveFileBusy ? "Deobfuscating..." : "Deep Deobfuscate (AST)"}</span>
          </button>
        )}

        {showCodeEditor && (
          <>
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
              className={`inline-flex shrink-0 items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium transition ${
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
              className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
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
              className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
              title="Search inside file (Ctrl+F)"
            >
              <Search className="h-3 w-3" />
              <span>Find</span>
            </button>
          </>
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
                              jumpToLocation(activeFile.path, sink.line);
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
                {isActiveFileBusy ? "Deobfuscating..." : "Deep Deobfuscate (AST)"}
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
    </section>
  );
}