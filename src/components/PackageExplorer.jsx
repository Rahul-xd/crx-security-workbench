import { useEffect, useMemo, useRef, useState } from "react";
import {
  Search,
  X,
  Folder,
  FileCode,
  Braces,
  Code,
  Palette,
  Image,
  Cpu,
  FileText,
  SlidersHorizontal,
  ShieldAlert,
  RotateCcw,
} from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";
import { DEFAULT_IGNORE_GLOBS } from "../engine/vendorAndEntropy.js";
import { getContextTooltip } from "../utils/contextMeta.js";

const CONTEXT_ORDER = {
  SW: 0,
  CS_ISOLATED: 1,
  CS_MAIN: 2,
  UI: 3,
  OFFSCREEN: 4,
  SANDBOX: 5,
  WAR: 6,
  UNKNOWN: 7,
};

const CONTEXT_BADGE_STYLES = {
  SW: "bg-red-950 text-red-200 border border-red-800/80",
  CS_ISOLATED: "bg-orange-950 text-orange-200 border border-orange-800/80",
  CS_MAIN: "bg-amber-950 text-amber-200 border border-amber-700/80",
  UI: "bg-blue-950 text-blue-200 border border-blue-800/80",
  OFFSCREEN: "bg-cyan-950 text-cyan-200 border border-cyan-800/80",
  SANDBOX: "bg-fuchsia-950 text-fuchsia-200 border border-fuchsia-800/80",
  WAR: "bg-purple-950 text-purple-200 border border-purple-800/80",
};

const CONTEXT_SHORT_LABEL = {
  SW: "SW",
  CS_ISOLATED: "CS-ISO",
  CS_MAIN: "CS-MAIN",
  UI: "UI",
  OFFSCREEN: "OFF",
  SANDBOX: "SBOX",
  WAR: "WAR",
};

const PRIORITY_SECTIONS = [
  { id: "manifest_dnr", label: "Manifest & DNR", muted: false, flat: true },
  { id: "core_scripts", label: "Core Scripts", muted: false, flat: true },
  { id: "pages_styles", label: "Pages & Styles", muted: false, flat: false },
  { id: "vendor", label: "Vendor Libraries", muted: true, flat: false },
  { id: "noise_assets", label: "Locales, Metadata & Assets", muted: true, flat: false },
];

const CONTEXT_CHIPS = [
  { id: "ALL", label: "ALL" },
  { id: "SW", label: "SW" },
  { id: "CS", label: "CS" },
  { id: "UI", label: "UI" },
  { id: "DNR", label: "DNR" },
  { id: "WASM", label: "WASM" },
  { id: "OBF", label: "OBF" },
  { id: "TROJAN", label: "TROJAN" },
];

const CHIP_TOOLTIPS = {
  ALL: "Show all files in the package",
  CS: "Content Scripts — ISOLATED and MAIN world injected scripts",
  DNR: "Declarative Net Request — MV3 static JSON rulesets",
  WASM: "WebAssembly — compiled .wasm binary modules",
  OBF: "Obfuscated / High-Entropy — scripts flagged for packing or obfuscation",
  TROJAN: "Trojan Vendor/Locale — skipped library files calling privileged extension APIs",
};

function getFileTypeIcon(file, isDnr) {
  const path = file.path || "";
  if (file.isWasm) {
    return <Cpu className="h-3.5 w-3.5 shrink-0 text-rose-400" />;
  }
  if (/\.(png|jpe?g|gif|webp|ico|svg)$/i.test(path)) {
    return <Image className="h-3.5 w-3.5 shrink-0 text-emerald-400" />;
  }
  if (file.isBinary) {
    return <Cpu className="h-3.5 w-3.5 shrink-0 text-slate-400" />;
  }
  if (/\.(js|mjs|cjs|ts|jsx|tsx)$/i.test(path)) {
    return <FileCode className="h-3.5 w-3.5 shrink-0 text-amber-400" />;
  }
  if (isDnr || /\.json$/i.test(path)) {
    return <Braces className="h-3.5 w-3.5 shrink-0 text-sky-400" />;
  }
  if (/\.html?$/i.test(path)) {
    return <Code className="h-3.5 w-3.5 shrink-0 text-orange-400" />;
  }
  if (/\.css$/i.test(path)) {
    return <Palette className="h-3.5 w-3.5 shrink-0 text-violet-400" />;
  }
  return <FileText className="h-3.5 w-3.5 shrink-0 text-slate-400" />;
}

function getPrimaryContextRank(contexts) {
  let best = CONTEXT_ORDER.UNKNOWN;
  for (const ctx of contexts ?? []) {
    const rank = CONTEXT_ORDER[ctx] ?? CONTEXT_ORDER.UNKNOWN;
    if (rank < best) best = rank;
  }
  return best;
}

function formatSizeShort(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function formatLargeSizeBadge(bytes) {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${Math.round(bytes / 1024)} KB`;
}

function splitPathParts(path) {
  const idx = path.lastIndexOf("/");
  if (idx === -1) return { dir: "", name: path };
  return { dir: path.slice(0, idx), name: path.slice(idx + 1) };
}

function matchesContextChip(file, chipId, dnrRuleSet) {
  if (chipId === "ALL") return true;
  const ctxs = file.contexts ?? [];
  if (chipId === "SW") return ctxs.includes("SW");
  if (chipId === "CS") return ctxs.includes("CS_ISOLATED") || ctxs.includes("CS_MAIN");
  if (chipId === "UI") return ctxs.includes("UI") || ctxs.includes("OFFSCREEN") || ctxs.includes("SANDBOX");
  if (chipId === "DNR") return dnrRuleSet.has(file.path);
  if (chipId === "WASM") return Boolean(file.isWasm);
  if (chipId === "OBF") return Boolean(file.isObfuscated || file.highEntropy);
  if (chipId === "TROJAN") return Boolean(file.hasTrojanApi);
  return true;
}

function buildFolderTree(files) {
  const root = { folders: new Map(), files: [] };
  for (const file of files) {
    const parts = file.path.split("/");
    let node = root;
    for (let i = 0; i < parts.length - 1; i++) {
      const dir = parts[i];
      if (!node.folders.has(dir)) {
        node.folders.set(dir, { folders: new Map(), files: [] });
      }
      node = node.folders.get(dir);
    }
    node.files.push({ name: parts[parts.length - 1], file });
  }
  return root;
}

function countTreeFiles(node) {
  let total = node.files.length;
  for (const child of node.folders.values()) {
    total += countTreeFiles(child);
  }
  return total;
}

function FileRow({
  file,
  displayName,
  subPath,
  indentClass,
  muted,
  dnrRuleSet,
  isSelected,
  isChecked,
  onSelectFile,
  onToggleCheckbox,
}) {
  const visibleContexts = (file.contexts ?? []).filter((c) => c !== "UNKNOWN");
  const isDnr = dnrRuleSet.has(file.path);
  const isObfFlagged = Boolean(file.isObfuscated || file.highEntropy);

  const obfTooltip = [
    file.highEntropy ? `entropy=${file.entropy}` : "",
    ...(file.obfuscationReasons ?? []),
  ]
    .filter(Boolean)
    .join(", ");

  return (
    <div
      data-file-path={file.path}
      onClick={() => onSelectFile(file.path)}
      className={`group flex cursor-pointer items-center gap-1.5 rounded px-1.5 py-1 text-xs ${indentClass} ${
        isSelected
          ? "bg-sky-950/90 text-sky-100"
          : muted && !file.hasTrojanApi
            ? "text-slate-400 hover:bg-slate-800/60"
            : "text-slate-200 hover:bg-slate-800/70"
      }`}
    >
      <input
        type="checkbox"
        checked={isChecked}
        disabled={file.isBinary}
        onClick={(e) => e.stopPropagation()}
        onChange={() => onToggleCheckbox(file.path)}
        title={
          file.isBinary
            ? "Binary assets are inventoried in metadata and excluded from XML code blocks"
            : "Include file in Gemini XML export"
        }
        className="h-3.5 w-3.5 shrink-0 cursor-pointer accent-sky-500 disabled:cursor-not-allowed disabled:opacity-35"
      />

      {getFileTypeIcon(file, isDnr)}

      <div
        className="min-w-0 flex-1 truncate"
        title={`${file.path} (${formatSizeShort(file.bytes)})`}
      >
        <span
          className={`font-mono text-[11px] ${
            file.isBinary || (muted && !file.hasTrojanApi) ? "text-slate-400" : ""
          }`}
        >
          {displayName}
        </span>
        {subPath && (
          <span className="ml-1 font-mono text-[10px] text-slate-500">{subPath}</span>
        )}
      </div>

      {file.bytes >= 50 * 1024 && (
        <span
          title={`File size: ${formatSizeShort(file.bytes)}`}
          className={
            file.bytes >= 250 * 1024
              ? "shrink-0 rounded border border-amber-800/70 bg-amber-950/50 px-1 py-0.5 font-mono text-[9px] font-semibold text-amber-300"
              : "shrink-0 font-mono text-[9px] text-slate-500"
          }
        >
          {formatLargeSizeBadge(file.bytes)}
        </span>
      )}

      {file.hasTrojanApi && (
        <span
          title={`Trojan vendor/locale APIs: ${(file.trojanMatches ?? []).join(", ")}`}
          className="shrink-0 rounded border border-red-600 bg-red-950 px-1 py-0.5 font-mono text-[9px] font-extrabold text-red-200"
        >
          TROJAN
        </span>
      )}

      {isObfFlagged && (
        <span
          title={`Obfuscated / high-entropy JS: ${obfTooltip}`}
          className="shrink-0 rounded border border-fuchsia-700/80 bg-fuchsia-950 px-1 py-0.5 font-mono text-[9px] font-bold text-fuchsia-200"
        >
          OBF
        </span>
      )}

      {isDnr && (
        <span
          title="Manifest V3 declarativeNetRequest static ruleset"
          className="shrink-0 rounded border border-amber-700/80 bg-amber-950 px-1 py-0.5 font-mono text-[9px] font-bold text-amber-200"
        >
          DNR
        </span>
      )}

      {file.isWasm && (
        <span className="shrink-0 rounded border border-fuchsia-700/80 bg-fuchsia-950 px-1 py-0.5 font-mono text-[9px] font-bold text-fuchsia-200">
          WASM
        </span>
      )}

      {file.isBinary && !file.isWasm && (
        <span className="shrink-0 rounded border border-slate-700 bg-slate-800 px-1 py-0.5 font-mono text-[9px] font-bold text-slate-400">
          BIN
        </span>
      )}

      {file.parseMode === "loose" && (
        <span
          title="Parsed using acorn-loose syntax recovery"
          className="shrink-0 rounded border border-amber-700/80 bg-amber-950 px-1 py-0.5 font-mono text-[9px] font-bold text-amber-300"
        >
          LOOSE
        </span>
      )}

      {file.parseMode === "regex-fallback" && (
        <span
          title="AST parse failed; scanned via regex fallback"
          className="shrink-0 rounded border border-amber-700/80 bg-amber-950 px-1 py-0.5 font-mono text-[9px] font-bold text-amber-300"
        >
          REGEX
        </span>
      )}

      {file.parseMode === "skipped-size" && (
        <span
          title="Exceeded 2.5 MB automatic AST ceiling"
          className="shrink-0 rounded border border-amber-700/80 bg-amber-950 px-1 py-0.5 font-mono text-[9px] font-bold text-amber-300"
        >
          &gt;2.5MB
        </span>
      )}

      {!file.isBinary && file.sinks.length > 0 && (
        <span
          title={`${file.sinks.length} sensitive sink(s) detected`}
          className="shrink-0 rounded border border-orange-800 bg-orange-950 px-1 py-0.5 font-mono text-[9px] font-bold text-orange-300"
        >
          {file.sinks.length}
        </span>
      )}

      {visibleContexts.slice(0, 2).map((ctx) => (
        <span
          key={ctx}
          title={getContextTooltip(ctx)}
          className={`shrink-0 rounded px-1 py-0.5 font-mono text-[9px] font-bold ${
            CONTEXT_BADGE_STYLES[ctx] || "bg-slate-800 text-slate-300"
          }`}
        >
          {CONTEXT_SHORT_LABEL[ctx] || ctx}
        </span>
      ))}
    </div>
  );
}

function FolderGroup({
  dirName,
  node,
  depth,
  muted,
  dnrRuleSet,
  selectedPaths,
  activePath,
  forceOpen,
  onSelectFile,
  onToggleCheckbox,
}) {
  const [isOpen, setIsOpen] = useState(depth === 0);
  const expanded = forceOpen || isOpen;
  const childCount = countTreeFiles(node);

  return (
    <div className={depth > 0 ? "ml-2.5" : "ml-1"}>
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        className="flex w-full cursor-pointer items-center gap-1.5 rounded px-1.5 py-0.5 text-left text-[11px] font-medium text-slate-400 select-none hover:bg-slate-800/60"
      >
        <Folder className="h-3 w-3 shrink-0 text-slate-500" />
        <span className="truncate">{dirName}</span>
        <span className="ml-auto font-mono text-[10px] text-slate-500">{childCount}</span>
      </button>
      {expanded && (
        <NestedFolderBranch
          node={node}
          depth={depth + 1}
          muted={muted}
          dnrRuleSet={dnrRuleSet}
          selectedPaths={selectedPaths}
          activePath={activePath}
          forceOpen={forceOpen}
          onSelectFile={onSelectFile}
          onToggleCheckbox={onToggleCheckbox}
        />
      )}
    </div>
  );
}

function NestedFolderBranch({
  node,
  depth,
  muted,
  dnrRuleSet,
  selectedPaths,
  activePath,
  forceOpen,
  onSelectFile,
  onToggleCheckbox,
}) {
  const sortedDirs = [...node.folders.keys()].sort((a, b) => a.localeCompare(b));

  return (
    <>
      {sortedDirs.map((dirName) => (
        <FolderGroup
          key={`${depth}:${dirName}`}
          dirName={dirName}
          node={node.folders.get(dirName)}
          depth={depth}
          muted={muted}
          dnrRuleSet={dnrRuleSet}
          selectedPaths={selectedPaths}
          activePath={activePath}
          forceOpen={forceOpen}
          onSelectFile={onSelectFile}
          onToggleCheckbox={onToggleCheckbox}
        />
      ))}

      {node.files.map(({ name, file }) => (
        <FileRow
          key={file.path}
          file={file}
          displayName={name}
          subPath=""
          indentClass={depth > 0 ? "ml-3" : "ml-1"}
          muted={muted}
          dnrRuleSet={dnrRuleSet}
          isSelected={activePath === file.path}
          isChecked={!file.isBinary && selectedPaths.has(file.path)}
          onSelectFile={onSelectFile}
          onToggleCheckbox={onToggleCheckbox}
        />
      ))}
    </>
  );
}

export default function PackageExplorer() {
  const report = useWorkbenchStore((s) => s.report);
  const selectedPaths = useWorkbenchStore((s) => s.selectedPaths);
  const activePath = useWorkbenchStore((s) => s.activePath);
  const fileFilter = useWorkbenchStore((s) => s.fileFilter);
  const contextFilter = useWorkbenchStore((s) => s.contextFilter);
  const includedOnly = useWorkbenchStore((s) => s.includedOnly);
  const ignoreGlobs = useWorkbenchStore((s) => s.ignoreGlobs);
  const selectionRules = useWorkbenchStore((s) => s.selectionRules);

  const setFileFilter = useWorkbenchStore((s) => s.setFileFilter);
  const setContextFilter = useWorkbenchStore((s) => s.setContextFilter);
  const setIncludedOnly = useWorkbenchStore((s) => s.setIncludedOnly);
  const setIgnoreGlobs = useWorkbenchStore((s) => s.setIgnoreGlobs);
  const updateSelectionRules = useWorkbenchStore((s) => s.updateSelectionRules);
  const setActivePath = useWorkbenchStore((s) => s.setActivePath);
  const toggleFileSelection = useWorkbenchStore((s) => s.toggleFileSelection);
  const setVisibleSelection = useWorkbenchStore((s) => s.setVisibleSelection);
  const selectCoreCustom = useWorkbenchStore((s) => s.selectCoreCustom);
  const selectFlowsAndFindings = useWorkbenchStore((s) => s.selectFlowsAndFindings);
  const selectAllText = useWorkbenchStore((s) => s.selectAllText);
  const selectNone = useWorkbenchStore((s) => s.selectNone);
  const includeTrojanVendors = useWorkbenchStore((s) => s.includeTrojanVendors);

  const [rulesOpen, setRulesOpen] = useState(false);
  const [openSections, setOpenSections] = useState({
    manifest_dnr: true,
    core_scripts: true,
    pages_styles: true,
    vendor: false,
    noise_assets: false,
  });
  const toggleSection = (id) => {
    setOpenSections((prev) => ({ ...prev, [id]: !prev[id] }));
  };
  const [globDraft, setGlobDraft] = useState(ignoreGlobs);
  const masterCheckboxRef = useRef(null);

  useEffect(() => {
    const onCloseOverlays = () => setRulesOpen(false);
    window.addEventListener("crx-wb:close-overlays", onCloseOverlays);
    return () => window.removeEventListener("crx-wb:close-overlays", onCloseOverlays);
  }, []);

  useEffect(() => {
    setGlobDraft(ignoreGlobs);
  }, [ignoreGlobs]);

  const files = report?.files ?? [];
  const stats = report?.stats ?? null;

  const dnrRuleSet = useMemo(
    () => new Set(report?.metadata?.dnrRulePaths ?? []),
    [report]
  );

  // Trojan vendor/locale files for the high-visibility alert banner
  const trojanFiles = useMemo(
    () => files.filter((f) => !f.isBinary && f.hasTrojanApi),
    [files]
  );

  const unselectedTrojanCount = useMemo(() => {
    let count = 0;
    for (const f of trojanFiles) {
      if (!selectedPaths.has(f.path)) count += 1;
    }
    return count;
  }, [trojanFiles, selectedPaths]);

  // Compute chip counts over the full report
  const chipCounts = useMemo(() => {
    const counts = {
      ALL: files.length,
      SW: 0,
      CS: 0,
      UI: 0,
      DNR: 0,
      WASM: 0,
      OBF: 0,
      TROJAN: 0,
    };
    for (const f of files) {
      if (matchesContextChip(f, "SW", dnrRuleSet)) counts.SW += 1;
      if (matchesContextChip(f, "CS", dnrRuleSet)) counts.CS += 1;
      if (matchesContextChip(f, "UI", dnrRuleSet)) counts.UI += 1;
      if (matchesContextChip(f, "DNR", dnrRuleSet)) counts.DNR += 1;
      if (matchesContextChip(f, "WASM", dnrRuleSet)) counts.WASM += 1;
      if (matchesContextChip(f, "OBF", dnrRuleSet)) counts.OBF += 1;
      if (matchesContextChip(f, "TROJAN", dnrRuleSet)) counts.TROJAN += 1;
    }
    return counts;
  }, [files, dnrRuleSet]);

  // Apply path search, context chip, and Included Only filter
  const visibleFiles = useMemo(() => {
    const q = fileFilter.trim().toLowerCase();
    return files.filter((file) => {
      if (q && !file.path.toLowerCase().includes(q)) return false;
      if (!matchesContextChip(file, contextFilter, dnrRuleSet)) return false;
      if (includedOnly && (file.isBinary || !selectedPaths.has(file.path))) return false;
      return true;
    });
  }, [files, fileFilter, contextFilter, dnrRuleSet, includedOnly, selectedPaths]);

  // Visible text paths for the tri-state master checkbox
  const visibleTextPaths = useMemo(
    () => visibleFiles.filter((f) => !f.isBinary).map((f) => f.path),
    [visibleFiles]
  );

  const selectedVisibleCount = useMemo(() => {
    let count = 0;
    for (const p of visibleTextPaths) {
      if (selectedPaths.has(p)) count += 1;
    }
    return count;
  }, [visibleTextPaths, selectedPaths]);

  const allVisibleSelected =
    visibleTextPaths.length > 0 && selectedVisibleCount === visibleTextPaths.length;
  const someVisibleSelected =
    selectedVisibleCount > 0 && selectedVisibleCount < visibleTextPaths.length;

  useEffect(() => {
    if (masterCheckboxRef.current) {
      masterCheckboxRef.current.indeterminate = someVisibleSelected;
    }
  }, [someVisibleSelected]);

  // Bucket visible files into the 5 priority-ordered sections
  const groupedSections = useMemo(() => {
    const buckets = {
      manifest_dnr: [],
      core_scripts: [],
      pages_styles: [],
      vendor: [],
      noise_assets: [],
    };

    for (const f of visibleFiles) {
      const group = buckets[f.priorityGroup] ? f.priorityGroup : "noise_assets";
      buckets[group].push(f);
    }

    // 1. Manifest & DNR: pin manifest.json first
    buckets.manifest_dnr.sort((a, b) => {
      if (a.path === "manifest.json") return -1;
      if (b.path === "manifest.json") return 1;
      return a.path.localeCompare(b.path);
    });

    // 2. Core Scripts: sort by execution context priority, then sink count desc, then path asc
    buckets.core_scripts.sort((a, b) => {
      const ctxDiff = getPrimaryContextRank(a.contexts) - getPrimaryContextRank(b.contexts);
      if (ctxDiff !== 0) return ctxDiff;
      const sinkDiff = (b.sinks?.length ?? 0) - (a.sinks?.length ?? 0);
      if (sinkDiff !== 0) return sinkDiff;
      return a.path.localeCompare(b.path);
    });

    // 3-5. Sort alphabetically (and float Trojan files to top of Vendor/Noise)
    for (const key of ["pages_styles", "vendor", "noise_assets"]) {
      buckets[key].sort((a, b) => {
        if (a.hasTrojanApi !== b.hasTrojanApi) return a.hasTrojanApi ? -1 : 1;
        return a.path.localeCompare(b.path);
      });
    }

    return PRIORITY_SECTIONS.map((sec) => {
      const secFiles = buckets[sec.id];
      const selectedInSection = secFiles.filter(
        (f) => !f.isBinary && selectedPaths.has(f.path)
      ).length;
      return {
        ...sec,
        files: secFiles,
        selectedInSection,
        tree: sec.flat ? null : buildFolderTree(secFiles),
      };
    });
  }, [visibleFiles, selectedPaths]);

  const hasActiveFilter =
    fileFilter.trim().length > 0 || contextFilter !== "ALL" || includedOnly;
  const rulesModified =
    selectionRules.maxKb > 0 ||
    !selectionRules.includeJs ||
    !selectionRules.includeHtml ||
    !selectionRules.includeJson ||
    !selectionRules.includeCss ||
    selectionRules.includeVendor ||
    selectionRules.includeLocale ||
    selectionRules.riskyOnly ||
    ignoreGlobs !== DEFAULT_IGNORE_GLOBS;

  const handleApplyGlobs = () => {
    setIgnoreGlobs(globDraft);
  };

  const handleResetGlobs = () => {
    setGlobDraft(DEFAULT_IGNORE_GLOBS);
    setIgnoreGlobs(DEFAULT_IGNORE_GLOBS);
  };

  return (
    <aside className="flex min-h-0 flex-col border-r border-slate-800 bg-slate-900/90">
      {/* Header */}
      <div className="flex shrink-0 items-center justify-between border-b border-slate-800 bg-slate-950/60 px-3 py-2">
        <span className="text-[11px] font-bold tracking-wider text-slate-400 uppercase">
          Package Explorer
        </span>

        <div className="flex items-center gap-2">
          {stats && (
            <span className="font-mono text-[10px] text-slate-500">
              {stats.totalEntries} entries
            </span>
          )}
          <button
            type="button"
            onClick={() => setRulesOpen((prev) => !prev)}
            className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold transition ${
              rulesOpen
                ? "border-sky-500 bg-sky-950 text-sky-200"
                : "border-slate-700 bg-slate-800/90 text-slate-300 hover:bg-slate-700"
            }`}
            title="Configure selection rules, presets, Max KB, and custom ignore globs"
          >
            <SlidersHorizontal className="h-3 w-3" />
            <span>Rules</span>
            {rulesModified && (
              <span className="h-1.5 w-1.5 rounded-full bg-sky-400" />
            )}
          </button>
        </div>
      </div>

      {/* High-Visibility Trojan Vendor/Locale Alert Banner */}
      {trojanFiles.length > 0 && (
        <div className="shrink-0 border-b border-red-900/90 bg-red-950/60 px-2.5 py-2 text-[11px] text-red-100">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-start gap-1.5">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
              <div>
                <div className="font-semibold text-red-200">
                  {trojanFiles.length} skipped vendor/locale JS{" "}
                  {trojanFiles.length === 1 ? "file calls" : "files call"} privileged APIs
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-red-300/90">
                  {trojanFiles
                    .slice(0, 2)
                    .map((f) => f.path.split("/").pop())
                    .join(", ")}
                  {trojanFiles.length > 2 ? ` +${trojanFiles.length - 2} more` : ""}
                </div>
              </div>
            </div>

            {unselectedTrojanCount > 0 ? (
              <button
                type="button"
                onClick={includeTrojanVendors}
                className="shrink-0 rounded border border-red-500 bg-red-600 px-2 py-0.5 font-mono text-[10px] font-bold text-white hover:bg-red-500"
                title="Add flagged vendor/locale scripts to Gemini XML export"
              >
                + Include
              </button>
            ) : (
              <span className="shrink-0 rounded border border-emerald-700 bg-emerald-950 px-1.5 py-0.5 font-mono text-[9px] font-bold text-emerald-300">
                INCLUDED
              </span>
            )}
          </div>
        </div>
      )}

      {/* Collapsible Selection Rules Drawer */}
      {rulesOpen && (
        <div className="shrink-0 border-b border-slate-700 bg-slate-950/90 p-2.5 text-xs">
          <div className="mb-2 grid grid-cols-2 gap-1">
            <button
              type="button"
              onClick={selectCoreCustom}
              className="rounded border border-sky-800/80 bg-sky-950/60 px-2 py-1 text-[11px] font-semibold text-sky-200 hover:bg-sky-900/70"
            >
              Core Custom
            </button>
            <button
              type="button"
              onClick={selectFlowsAndFindings}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
            >
              Flows &amp; Findings
            </button>
            <button
              type="button"
              onClick={selectAllText}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
            >
              All Text
            </button>
            <button
              type="button"
              onClick={selectNone}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
            >
              None
            </button>
          </div>

          <div className="mb-2 flex items-center justify-between gap-2">
            <label
              htmlFor="wb-max-kb"
              className="text-[11px] font-medium text-slate-400"
            >
              Max File Size (KB, 0 = no cap)
            </label>
            <input
              id="wb-max-kb"
              type="number"
              min="0"
              step="50"
              value={selectionRules.maxKb}
              onChange={(e) =>
                updateSelectionRules({ maxKb: Math.max(0, Number(e.target.value) || 0) })
              }
              className="w-20 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-right font-mono text-[11px] text-slate-100 outline-none focus:border-sky-500"
            />
          </div>

          <div className="mb-2.5 grid grid-cols-2 gap-x-2 gap-y-1 text-[11px] text-slate-300">
            {[
              ["includeJs", "JS / TS"],
              ["includeHtml", "HTML"],
              ["includeJson", "JSON"],
              ["includeCss", "CSS"],
              ["includeVendor", "Vendor Libs"],
              ["includeLocale", "Locales"],
              ["riskyOnly", "Risky Only"],
            ].map(([key, label]) => (
              <label key={key} className="flex cursor-pointer items-center gap-1.5 select-none">
                <input
                  type="checkbox"
                  checked={Boolean(selectionRules[key])}
                  onChange={(e) => updateSelectionRules({ [key]: e.target.checked })}
                  className="h-3.5 w-3.5 accent-sky-500"
                />
                <span>{label}</span>
              </label>
            ))}
          </div>

          <div>
            <div className="mb-1 flex items-center justify-between">
              <label
                htmlFor="wb-ignore-globs"
                className="text-[10px] font-semibold tracking-wider text-slate-400 uppercase"
              >
                Ignore Globs (persisted)
              </label>
              <button
                type="button"
                onClick={handleResetGlobs}
                className="inline-flex items-center gap-1 text-[10px] text-slate-400 hover:text-sky-300"
                title="Reset ignore globs to defaults"
              >
                <RotateCcw className="h-2.5 w-2.5" />
                <span>Reset</span>
              </button>
            </div>
            <textarea
              id="wb-ignore-globs"
              rows={2}
              value={globDraft}
              onChange={(e) => setGlobDraft(e.target.value)}
              placeholder="*.map, _metadata/**, assets/**"
              className="w-full rounded border border-slate-700 bg-slate-900 p-1.5 font-mono text-[11px] text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500"
            />
            <div className="mt-1 flex justify-end">
              <button
                type="button"
                disabled={globDraft === ignoreGlobs}
                onClick={handleApplyGlobs}
                className="rounded bg-sky-600 px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Apply Globs
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Search, Context Filter Chips & Tri-State Master Controls */}
      <div className="flex shrink-0 flex-col gap-2 border-b border-slate-800 p-2">
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            data-explorer-search="true"
            type="text"
            value={fileFilter}
            onChange={(e) => setFileFilter(e.target.value)}
            placeholder="Filter paths (e.g. background, wasm)..."
            className="w-full rounded-md border border-slate-700 bg-slate-950 py-1.5 pr-7 pl-8 text-xs text-slate-200 placeholder-slate-500 outline-none focus:border-sky-500"
          />
          {fileFilter && (
            <button
              type="button"
              onClick={() => setFileFilter("")}
              className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-0.5 text-slate-500 hover:text-slate-200"
              title="Clear filter"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Context Filter Chips */}
        <div className="flex flex-wrap gap-1">
          {CONTEXT_CHIPS.map((chip) => {
            const count = chipCounts[chip.id] ?? 0;
            if (
              chip.id !== "ALL" &&
              chip.id !== "SW" &&
              chip.id !== "CS" &&
              chip.id !== "UI" &&
              count === 0 &&
              contextFilter !== chip.id
            ) {
              return null;
            }
            const active = contextFilter === chip.id;
            return (
              <button
                key={chip.id}
                type="button"
                title={CHIP_TOOLTIPS[chip.id] || getContextTooltip(chip.id)}
                onClick={() => setContextFilter(chip.id)}
                className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold transition ${
                  active
                    ? "bg-sky-600 text-white"
                    : chip.id === "TROJAN" && count > 0
                      ? "border border-red-700/80 bg-red-950/70 text-red-200 hover:bg-red-900"
                      : "border border-slate-700 bg-slate-800/80 text-slate-400 hover:text-slate-200"
                }`}
              >
                {chip.label}
                {chip.id !== "ALL" ? ` ${count}` : ""}
              </button>
            );
          })}
        </div>

        {/* Tri-State Master Checkbox + Included Only Toggle */}
        <div className="flex items-center justify-between gap-2 pt-0.5 text-[11px]">
          <label className="flex cursor-pointer items-center gap-1.5 text-slate-300 select-none">
            <input
              ref={masterCheckboxRef}
              type="checkbox"
              checked={allVisibleSelected}
              disabled={visibleTextPaths.length === 0}
              onChange={() =>
                setVisibleSelection(visibleTextPaths, !allVisibleSelected)
              }
              className="h-3.5 w-3.5 cursor-pointer accent-sky-500 disabled:cursor-not-allowed disabled:opacity-35"
            />
            <span className="font-mono text-[10px] text-slate-400">
              {selectedVisibleCount}/{visibleTextPaths.length} visible text
            </span>
          </label>

          <label className="flex cursor-pointer items-center gap-1 text-[10px] font-medium text-slate-400 select-none hover:text-slate-200">
            <input
              type="checkbox"
              checked={includedOnly}
              onChange={(e) => setIncludedOnly(e.target.checked)}
              className="h-3 w-3 accent-sky-500"
            />
            <span>Included Only</span>
          </label>
        </div>
      </div>

      {/* Priority-Grouped Explorer Tree */}
      <div className="min-h-0 flex-1 overflow-auto p-1.5">
        {visibleFiles.length === 0 ? (
          <div className="p-4 text-center text-xs text-slate-500">
            No files match the current filter.
          </div>
        ) : (
          groupedSections.map((section) => {
            if (section.files.length === 0) return null;
            const shouldForceOpen =
              hasActiveFilter || section.files.some((f) => f.hasTrojanApi);
            const isExpanded = shouldForceOpen || Boolean(openSections[section.id]);

            return (
              <div key={section.id} className="mb-2">
                <button
                  type="button"
                  onClick={() => toggleSection(section.id)}
                  className={`flex w-full cursor-pointer items-center justify-between rounded px-2 py-1 text-left text-[10px] font-bold tracking-wider uppercase select-none hover:bg-slate-800/70 ${
                    section.muted ? "text-slate-500" : "text-slate-300"
                  }`}
                >
                  <span>
                    {isExpanded ? "▾" : "▸"} {section.label}
                  </span>
                  <span className="font-mono text-[10px] font-normal text-slate-500">
                    {section.selectedInSection > 0
                      ? `${section.selectedInSection}/${section.files.length}`
                      : section.files.length}
                  </span>
                </button>

                {isExpanded && (
                  <div className="mt-0.5">
                    {section.flat ? (
                      section.files.map((file) => {
                        const { dir, name } = splitPathParts(file.path);
                        return (
                          <FileRow
                            key={file.path}
                            file={file}
                            displayName={name}
                            subPath={dir ? `${dir}/` : ""}
                            indentClass="ml-1"
                            muted={section.muted}
                            dnrRuleSet={dnrRuleSet}
                            isSelected={activePath === file.path}
                            isChecked={!file.isBinary && selectedPaths.has(file.path)}
                            onSelectFile={setActivePath}
                            onToggleCheckbox={toggleFileSelection}
                          />
                        );
                      })
                    ) : (
                      <NestedFolderBranch
                        node={section.tree}
                        depth={0}
                        muted={section.muted}
                        dnrRuleSet={dnrRuleSet}
                        selectedPaths={selectedPaths}
                        activePath={activePath}
                        forceOpen={shouldForceOpen}
                        onSelectFile={setActivePath}
                        onToggleCheckbox={toggleFileSelection}
                      />
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Footer Stats */}
      {stats && (
        <div className="flex shrink-0 items-center justify-between border-t border-slate-800 bg-slate-950/60 px-3 py-1.5 font-mono text-[10px] text-slate-400">
          <span>{stats.jsFilesParsed} JS AST</span>
          <span>{stats.vendorFiles} vendor</span>
          <span>{stats.localeFiles} locale</span>
          <span>
            {stats.binaryFiles} bin{stats.wasmFiles > 0 ? ` (${stats.wasmFiles}w)` : ""}
          </span>
        </div>
      )}
    </aside>
  );
}