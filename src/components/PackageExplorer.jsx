import { useMemo } from "react";
import { Search, X, Folder, FileCode, FileText, Cpu, FileArchive } from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";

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

function buildTree(files, filterText) {
  const root = { folders: new Map(), files: [] };
  const query = filterText.trim().toLowerCase();

  for (const file of files) {
    if (query && !file.path.toLowerCase().includes(query)) continue;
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

function formatKb(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function TreeBranch({
  node,
  depth,
  selectedPaths,
  activePath,
  onSelectFile,
  onToggleCheckbox,
}) {
  const sortedDirs = [...node.folders.keys()].sort((a, b) => a.localeCompare(b));

  return (
    <>
      {sortedDirs.map((dirName) => {
        const child = node.folders.get(dirName);
        const childCount = countTreeFiles(child);
        return (
          <details
            key={`${depth}:${dirName}`}
            open
            className={depth > 0 ? "ml-3" : ""}
          >
            <summary className="flex cursor-pointer list-none items-center gap-1.5 rounded px-1.5 py-1 text-xs font-medium text-slate-300 select-none hover:bg-slate-800/70">
              <Folder className="h-3.5 w-3.5 shrink-0 text-sky-400/80" />
              <span className="truncate">{dirName}</span>
              <span className="ml-auto font-mono text-[10px] text-slate-500">
                {childCount}
              </span>
            </summary>
            <TreeBranch
              node={child}
              depth={depth + 1}
              selectedPaths={selectedPaths}
              activePath={activePath}
              onSelectFile={onSelectFile}
              onToggleCheckbox={onToggleCheckbox}
            />
          </details>
        );
      })}

      {node.files.map(({ name, file }) => {
        const isSelected = activePath === file.path;
        const isChecked = !file.isBinary && selectedPaths.has(file.path);
        const visibleContexts = (file.contexts ?? []).filter((c) => c !== "UNKNOWN");
        const isJs = /\.(js|mjs|cjs|ts|jsx|tsx)$/i.test(file.path);

        return (
          <div
            key={file.path}
            onClick={() => onSelectFile(file.path)}
            className={`group flex cursor-pointer items-center gap-1.5 rounded px-1.5 py-1 text-xs ${
              depth > 0 ? "ml-3" : ""
            } ${
              isSelected
                ? "bg-sky-950/90 text-sky-100"
                : "text-slate-300 hover:bg-slate-800/70"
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

            {file.isWasm ? (
              <Cpu className="h-3.5 w-3.5 shrink-0 text-fuchsia-400" />
            ) : file.isBinary ? (
              <FileArchive className="h-3.5 w-3.5 shrink-0 text-slate-500" />
            ) : isJs ? (
              <FileCode className="h-3.5 w-3.5 shrink-0 text-amber-300/80" />
            ) : (
              <FileText className="h-3.5 w-3.5 shrink-0 text-slate-400" />
            )}

            <span
              className={`min-w-0 flex-1 truncate font-mono text-[11px] ${
                file.isBinary ? "text-slate-400" : ""
              }`}
              title={`${file.path} (${formatKb(file.bytes)})`}
            >
              {name}
            </span>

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
                title="Exceeded 2 MB automatic AST ceiling"
                className="shrink-0 rounded border border-amber-700/80 bg-amber-950 px-1 py-0.5 font-mono text-[9px] font-bold text-amber-300"
              >
                &gt;2MB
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
                title={`Execution context: ${ctx}`}
                className={`shrink-0 rounded px-1 py-0.5 font-mono text-[9px] font-bold ${
                  CONTEXT_BADGE_STYLES[ctx] || "bg-slate-800 text-slate-300"
                }`}
              >
                {CONTEXT_SHORT_LABEL[ctx] || ctx}
              </span>
            ))}
          </div>
        );
      })}
    </>
  );
}

export default function PackageExplorer() {
  const report = useWorkbenchStore((s) => s.report);
  const selectedPaths = useWorkbenchStore((s) => s.selectedPaths);
  const activePath = useWorkbenchStore((s) => s.activePath);
  const fileFilter = useWorkbenchStore((s) => s.fileFilter);
  const setFileFilter = useWorkbenchStore((s) => s.setFileFilter);
  const setActivePath = useWorkbenchStore((s) => s.setActivePath);
  const toggleFileSelection = useWorkbenchStore((s) => s.toggleFileSelection);
  const selectAllText = useWorkbenchStore((s) => s.selectAllText);
  const selectFlowsAndFindings = useWorkbenchStore((s) => s.selectFlowsAndFindings);
  const selectNone = useWorkbenchStore((s) => s.selectNone);

  const files = report?.files ?? [];
  const stats = report?.stats ?? null;

  const tree = useMemo(() => buildTree(files, fileFilter), [files, fileFilter]);

  return (
    <aside className="flex min-h-0 flex-col border-r border-slate-800 bg-slate-900/90">
      <div className="flex shrink-0 items-center justify-between border-b border-slate-800 bg-slate-950/60 px-3 py-2">
        <span className="text-[11px] font-bold tracking-wider text-slate-400 uppercase">
          Package Explorer
        </span>
        {stats && (
          <span className="font-mono text-[10px] text-slate-500">
            {stats.totalEntries} entries
          </span>
        )}
      </div>

      <div className="flex shrink-0 flex-col gap-2 border-b border-slate-800 p-2">
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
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

        <div className="grid grid-cols-3 gap-1">
          <button
            type="button"
            onClick={selectAllText}
            className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
          >
            All Text
          </button>
          <button
            type="button"
            onClick={selectFlowsAndFindings}
            className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
          >
            Flows &amp; Findings
          </button>
          <button
            type="button"
            onClick={selectNone}
            className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
          >
            None
          </button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto p-1.5">
        {countTreeFiles(tree) === 0 ? (
          <div className="p-3 text-center text-xs text-slate-500">
            No files match &ldquo;{fileFilter}&rdquo;.
          </div>
        ) : (
          <TreeBranch
            node={tree}
            depth={0}
            selectedPaths={selectedPaths}
            activePath={activePath}
            onSelectFile={setActivePath}
            onToggleCheckbox={toggleFileSelection}
          />
        )}
      </div>

      {stats && (
        <div className="flex shrink-0 items-center justify-between border-t border-slate-800 bg-slate-950/60 px-3 py-1.5 font-mono text-[10px] text-slate-400">
          <span>{stats.textFiles} text</span>
          <span>
            {stats.binaryFiles} bin{stats.wasmFiles > 0 ? ` (${stats.wasmFiles} wasm)` : ""}
          </span>
          <span>{stats.jsFilesParsed} JS AST</span>
        </div>
      )}
    </aside>
  );
}