import { useCallback, useEffect, useRef, useState } from "react";
import { Upload, FolderOpen, Shield, X, RefreshCw } from "lucide-react";
import {
  useWorkbenchStore,
  PANE_WIDTH_LIMITS,
} from "./store/useWorkbenchStore.js";
import { terminateAnalysisWorker } from "./worker/workerClient.js";
import {
  UNPACK_LIMITS,
  isTextExtension,
  extractDnrPathsFromManifestText,
  getRasterMimeType,
} from "./engine/crxUnpacker.js";
import TopBar from "./components/TopBar.jsx";
import StatusBar from "./components/StatusBar.jsx";
import ShortcutsModal from "./components/ShortcutsModal.jsx";
import CommandPalette from "./components/CommandPalette.jsx";
import PackageExplorer from "./components/PackageExplorer.jsx";
import CodeViewer from "./components/CodeViewer.jsx";
import TriagePanel from "./components/TriagePanel.jsx";

const SKIP_TRAVERSAL_DIR_NAMES = new Set([".git", "node_modules"]);
const SKIP_TRAVERSAL_PATH_RE = /(?:^|\/)(?:\.git|node_modules)\//i;
const ARCHIVE_EXT_RE = /\.(crx|zip)$/i;
const WASM_EXT_RE = /\.wasm$/i;
const MIN_CENTER_PANE_WIDTH = 360;
const MAX_MANIFEST_PEEK_BYTES = 2 * 1024 * 1024;

function bytesToMagicHex(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const count = Math.min(bytes.byteLength, 16);
  const parts = [];
  for (let i = 0; i < count; i++) {
    parts.push(bytes[i].toString(16).padStart(2, "0").toUpperCase());
  }
  return parts.join(" ");
}

function readAllDirectoryEntries(dirEntry) {
  return new Promise((resolve, reject) => {
    const reader = dirEntry.createReader();
    const collected = [];

    const readNextBatch = () => {
      reader.readEntries(
        (batch) => {
          if (!batch || batch.length === 0) {
            resolve(collected);
            return;
          }
          for (let i = 0; i < batch.length; i++) {
            collected.push(batch[i]);
          }
          readNextBatch();
        },
        (err) => reject(err)
      );
    };

    readNextBatch();
  });
}

function fileEntryToFile(fileEntry) {
  return new Promise((resolve, reject) => {
    fileEntry.file(resolve, reject);
  });
}

function normalizeRelPath(rawPath) {
  return String(rawPath || "")
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .replace(/^\.\//, "");
}

async function buildForceTextPathsFromFolderFiles(collectedFiles) {
  const forceTextPaths = new Set();
  const candidates = [];

  for (let i = 0; i < collectedFiles.length; i++) {
    const item = collectedFiles[i];
    const clean = normalizeRelPath(item.relPath);
    if (!clean) continue;

    const segments = clean.split("/");
    const isRootManifest =
      segments.length === 1 && segments[0] === "manifest.json";
    const isWrappedManifest =
      segments.length === 2 && segments[1] === "manifest.json";
    if (!isRootManifest && !isWrappedManifest) continue;

    const size = Number(item.file.size) || 0;
    if (size > MAX_MANIFEST_PEEK_BYTES) continue;

    candidates.push({
      file: item.file,
      wrapperPrefix: isWrappedManifest ? `${segments[0]}/` : "",
      isRoot: isRootManifest,
    });
  }

  if (candidates.length === 0) return forceTextPaths;

  candidates.sort((a, b) => (a.isRoot === b.isRoot ? 0 : a.isRoot ? -1 : 1));
  const chosen = candidates[0];

  try {
    const rawText = await chosen.file.text();
    const dnrPaths = extractDnrPathsFromManifestText(rawText);
    for (let i = 0; i < dnrPaths.length; i++) {
      const p = normalizeRelPath(dnrPaths[i]);
      if (!p) continue;
      forceTextPaths.add(p);
      if (chosen.wrapperPrefix) {
        forceTextPaths.add(normalizeRelPath(`${chosen.wrapperPrefix}${p}`));
      }
    }
  } catch {
    // Fall back to default extension-based detection if manifest cannot be read
  }

  return forceTextPaths;
}

async function buildFolderDescriptor(relPath, file, counters, forceTextPaths) {
  counters.entryCount += 1;
  if (counters.entryCount > UNPACK_LIMITS.MAX_ENTRIES) {
    throw new Error(
      `Folder exceeds maximum entry limit (${UNPACK_LIMITS.MAX_ENTRIES}).`
    );
  }

  const size = Number(file.size) || 0;
  counters.totalBytes += size;
  if (counters.totalBytes > UNPACK_LIMITS.MAX_DECLARED_ARCHIVE_BYTES) {
    throw new Error("Folder exceeds 1 GB total archive safety limit.");
  }

  const cleanRel = normalizeRelPath(relPath);
  const isWasm = WASM_EXT_RE.test(cleanRel);
  const isForcedText = forceTextPaths.has(cleanRel);
  const isText = isForcedText || (!isWasm && isTextExtension(cleanRel));

  if (isText) {
    if (size > UNPACK_LIMITS.MAX_SINGLE_TEXT_BYTES) {
      return {
        path: relPath,
        bytes: size,
        isBinary: false,
        isWasm: false,
        magicHex: "",
        buffer: null,
        skippedReason: "exceeds_single_text_limit",
      };
    }

    if (counters.loadedBytes + size > UNPACK_LIMITS.MAX_INFLATED_BYTES) {
      throw new Error("Folder text payload exceeds 300 MB RAM safety limit.");
    }
    counters.loadedBytes += size;

    const buffer = await file.arrayBuffer();
    return {
      path: relPath,
      bytes: size,
      isBinary: false,
      isWasm: false,
      magicHex: "",
      buffer,
      skippedReason: null,
    };
  }

  const basename = cleanRel.slice(cleanRel.lastIndexOf("/") + 1);
  const isExtensionless = !basename.includes(".");
  const rasterMime = !isWasm ? getRasterMimeType(cleanRel) : null;

  if (isWasm) {
    if (
      size <= UNPACK_LIMITS.MAX_WASM_PARSE_BYTES &&
      counters.loadedBytes + size <= UNPACK_LIMITS.MAX_INFLATED_BYTES
    ) {
      counters.loadedBytes += size;
      const buffer = await file.arrayBuffer();
      return {
        path: relPath,
        isBinary: true,
        isWasm: true,
        bytes: size,
        buffer,
        skippedReason: null,
      };
    }

    const buffer = await file.slice(0, 16).arrayBuffer();
    return {
      path: relPath,
      isBinary: true,
      isWasm: true,
      bytes: size,
      buffer,
      skippedReason: "binary_magic_skipped_size",
    };
  }

  if (rasterMime) {
    const withinRasterBudget =
      size <= UNPACK_LIMITS.MAX_RASTER_PREVIEW_BYTES &&
      counters.cumulativeRasterBytes + size <=
        UNPACK_LIMITS.MAX_RASTER_PREVIEW_TOTAL_BYTES &&
      counters.loadedBytes + size <= UNPACK_LIMITS.MAX_INFLATED_BYTES;

    if (withinRasterBudget) {
      counters.loadedBytes += size;
      counters.cumulativeRasterBytes += size;
      const buffer = await file.arrayBuffer();
      return {
        path: relPath,
        isBinary: true,
        isWasm: false,
        bytes: size,
        buffer,
        skippedReason: null,
      };
    }

    const buffer = await file.slice(0, 16).arrayBuffer();
    return {
      path: relPath,
      isBinary: true,
      isWasm: false,
      bytes: size,
      buffer,
      skippedReason:
        size > UNPACK_LIMITS.MAX_BINARY_MAGIC_BYTES ||
        counters.loadedBytes + size > UNPACK_LIMITS.MAX_INFLATED_BYTES
          ? "binary_magic_skipped_size"
          : null,
    };
  }

  if (isExtensionless) {
    if (
      size <= UNPACK_LIMITS.MAX_BINARY_MAGIC_BYTES &&
      counters.loadedBytes + size <= UNPACK_LIMITS.MAX_INFLATED_BYTES
    ) {
      counters.loadedBytes += size;
      const buffer = await file.arrayBuffer();
      return {
        path: relPath,
        bytes: size,
        isBinary: false,
        isWasm: false,
        magicHex: "",
        buffer,
        skippedReason: null,
      };
    }

    let magicHex = "";
    if (size > 0) {
      const sliceBuf = await file.slice(0, 16).arrayBuffer();
      magicHex = bytesToMagicHex(sliceBuf);
    }
    return {
      path: relPath,
      bytes: size,
      isBinary: true,
      isWasm: magicHex.startsWith("00 61 73 6D"),
      magicHex,
      buffer: null,
      skippedReason: "binary_magic_skipped_size",
    };
  }

  const withinMagicCap =
    size <= UNPACK_LIMITS.MAX_BINARY_MAGIC_BYTES &&
    counters.loadedBytes + size <= UNPACK_LIMITS.MAX_INFLATED_BYTES;
  if (withinMagicCap) {
    counters.loadedBytes += size;
  }
  const buffer = withinMagicCap
    ? await file.arrayBuffer()
    : await file.slice(0, 16).arrayBuffer();
  return {
    path: relPath,
    isBinary: true,
    isWasm: false,
    bytes: size,
    buffer,
    skippedReason: withinMagicCap ? null : "binary_magic_skipped_size",
  };
}

async function buildFolderDescriptors(collectedFiles) {
  const forceTextPaths =
    await buildForceTextPathsFromFolderFiles(collectedFiles);
  const descriptors = [];
  const counters = {
    entryCount: 0,
    totalBytes: 0,
    loadedBytes: 0,
    cumulativeRasterBytes: 0,
  };

  for (let i = 0; i < collectedFiles.length; i++) {
    const { relPath, file } = collectedFiles[i];
    const descriptor = await buildFolderDescriptor(
      relPath,
      file,
      counters,
      forceTextPaths
    );
    descriptors.push(descriptor);
  }

  return descriptors;
}

async function collectFromFileSystemEntries(rootEntries) {
  const collectedFiles = [];

  const walkEntry = async (entry, prefix) => {
    if (!entry) return;
    if (entry.isDirectory) {
      if (SKIP_TRAVERSAL_DIR_NAMES.has(entry.name)) return;
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      const children = await readAllDirectoryEntries(entry);
      for (const child of children) {
        await walkEntry(child, nextPrefix);
      }
      return;
    }

    if (entry.isFile) {
      const relPath = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (SKIP_TRAVERSAL_PATH_RE.test(relPath)) return;
      if (collectedFiles.length >= UNPACK_LIMITS.MAX_ENTRIES) {
        throw new Error(
          `Folder exceeds maximum entry limit (${UNPACK_LIMITS.MAX_ENTRIES}).`
        );
      }
      const file = await fileEntryToFile(entry);
      collectedFiles.push({ relPath, file });
    }
  };

  for (const entry of rootEntries) {
    await walkEntry(entry, "");
  }

  return buildFolderDescriptors(collectedFiles);
}

async function collectFromFileList(fileList) {
  const collectedFiles = [];
  let folderName = "unpacked-extension";

  const files = Array.from(fileList || []);
  for (const file of files) {
    const rawRel = (file.webkitRelativePath || file.name || "").replace(
      /\\/g,
      "/"
    );
    if (!rawRel || SKIP_TRAVERSAL_PATH_RE.test(rawRel)) continue;

    if (folderName === "unpacked-extension" && rawRel.includes("/")) {
      folderName = rawRel.split("/")[0] || folderName;
    }

    collectedFiles.push({ relPath: rawRel, file });
  }

  const descriptors = await buildFolderDescriptors(collectedFiles);
  return { descriptors, folderName };
}

function isFormInputElement(target) {
  if (!target || !(target instanceof Element)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (target.closest(".cm-panels")) return true;
  return false;
}

function isInsideCodeMirror(target) {
  if (!target || !(target instanceof Element)) return false;
  return Boolean(target.closest(".cm-editor"));
}

function isInteractiveControlElement(target) {
  if (!target || !(target instanceof Element)) return false;
  const tag = target.tagName;
  if (tag === "BUTTON" || tag === "A" || tag === "SUMMARY") return true;
  if (target.closest("button, a, summary, [role='button']")) return true;
  return false;
}

export default function App() {
  const report = useWorkbenchStore((s) => s.report);
  const isAnalyzing = useWorkbenchStore((s) => s.isAnalyzing);
  const progress = useWorkbenchStore((s) => s.progress);
  const error = useWorkbenchStore((s) => s.error);
  const leftPaneWidth = useWorkbenchStore((s) => s.leftPaneWidth);
  const rightPaneWidth = useWorkbenchStore((s) => s.rightPaneWidth);
  const explorerCollapsed = useWorkbenchStore((s) => s.explorerCollapsed);
  const triageCollapsed = useWorkbenchStore((s) => s.triageCollapsed);
  const focusedPane = useWorkbenchStore((s) => s.focusedPane);
  const codeFocusMode = useWorkbenchStore((s) => s.codeFocusMode);

  const analyzeFile = useWorkbenchStore((s) => s.analyzeFile);
  const analyzeFolderFiles = useWorkbenchStore((s) => s.analyzeFolderFiles);
  const setError = useWorkbenchStore((s) => s.setError);
  const clearError = useWorkbenchStore((s) => s.clearError);
  const setLeftPaneWidth = useWorkbenchStore((s) => s.setLeftPaneWidth);
  const setRightPaneWidth = useWorkbenchStore((s) => s.setRightPaneWidth);
  const resetPaneWidths = useWorkbenchStore((s) => s.resetPaneWidths);
  const setFocusedPane = useWorkbenchStore((s) => s.setFocusedPane);
  const toggleExplorerCollapsed = useWorkbenchStore(
    (s) => s.toggleExplorerCollapsed
  );
  const toggleTriageCollapsed = useWorkbenchStore(
    (s) => s.toggleTriageCollapsed
  );
  const setExplorerCollapsed = useWorkbenchStore((s) => s.setExplorerCollapsed);
  const setTriageCollapsed = useWorkbenchStore((s) => s.setTriageCollapsed);
  const closeTab = useWorkbenchStore((s) => s.closeTab);
  const toggleShortcutsModal = useWorkbenchStore((s) => s.toggleShortcutsModal);
  const toggleCodeFocusMode = useWorkbenchStore((s) => s.toggleCodeFocusMode);

  const archiveInputRef = useRef(null);
  const folderInputRef = useRef(null);
  const dragDepthRef = useRef(0);
  const resizeSessionRef = useRef(null);

  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const [liveLeftWidth, setLiveLeftWidth] = useState(null);
  const [liveRightWidth, setLiveRightWidth] = useState(null);
  const [activeResizeSide, setActiveResizeSide] = useState(null);

  // Attach non-standard directory attributes imperatively for React 19 cleanliness
  useEffect(() => {
    const input = folderInputRef.current;
    if (!input) return;
    input.setAttribute("webkitdirectory", "");
    input.setAttribute("directory", "");
  }, []);

  const openArchivePicker = useCallback(() => {
    if (archiveInputRef.current) {
      archiveInputRef.current.click();
    }
  }, []);

  const openFolderPicker = useCallback(() => {
    if (folderInputRef.current) {
      folderInputRef.current.click();
    }
  }, []);

  const handleArchiveSelected = useCallback(
    (event) => {
      const file = event.target.files?.[0];
      if (file) {
        analyzeFile(file);
      }
      event.target.value = "";
    },
    [analyzeFile]
  );

  const handleFolderSelected = useCallback(
    async (event) => {
      const files = event.target.files;
      if (!files || files.length === 0) return;

      try {
        const { descriptors, folderName } = await collectFromFileList(files);
        if (descriptors.length === 0) {
          setError("No readable files were found in the selected folder.");
        } else {
          await analyzeFolderFiles(descriptors, folderName);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        event.target.value = "";
      }
    },
    [analyzeFolderFiles, setError]
  );

  // Clean up Web Worker on unmount
  useEffect(() => {
    return () => {
      terminateAnalysisWorker();
    };
  }, []);

  // Global drag-and-drop supporting .crx/.zip archives AND unpacked folders
  useEffect(() => {
    const onDragEnter = (e) => {
      e.preventDefault();
      dragDepthRef.current += 1;
      setIsDraggingFile(true);
    };

    const onDragOver = (e) => {
      e.preventDefault();
    };

    const onDragLeave = (e) => {
      e.preventDefault();
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) {
        setIsDraggingFile(false);
      }
    };

    const onDrop = async (e) => {
      e.preventDefault();
      dragDepthRef.current = 0;
      setIsDraggingFile(false);

      const items = Array.from(e.dataTransfer?.items ?? []);
      const fsEntries = items
        .map((item) =>
          typeof item.webkitGetAsEntry === "function"
            ? item.webkitGetAsEntry()
            : null
        )
        .filter(Boolean);

      const hasDirectory = fsEntries.some((entry) => entry.isDirectory);
      const isMultiFileDrop = fsEntries.length > 1;

      if (hasDirectory || isMultiFileDrop) {
        try {
          const folderName =
            fsEntries.length === 1 && fsEntries[0].isDirectory
              ? fsEntries[0].name
              : "dropped-folder";
          const descriptors = await collectFromFileSystemEntries(fsEntries);
          if (descriptors.length === 0) {
            setError("Dropped folder contains no readable files.");
            return;
          }
          await analyzeFolderFiles(descriptors, folderName);
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        }
        return;
      }

      const file = e.dataTransfer?.files?.[0];
      if (!file) return;

      if (ARCHIVE_EXT_RE.test(file.name)) {
        analyzeFile(file);
        return;
      }

      analyzeFile(file);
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
  }, [analyzeFile, analyzeFolderFiles, setError]);

  // Global analyst keyboard shortcuts
  useEffect(() => {
    const onKeyDown = (e) => {
      const store = useWorkbenchStore.getState();

      // ? -> Toggle Shortcuts Cheatsheet (outside form inputs & CodeMirror, no Ctrl/Meta/Alt)
      if (
        e.key === "?" &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        !isFormInputElement(e.target) &&
        !isInsideCodeMirror(e.target)
      ) {
        e.preventDefault();
        toggleShortcutsModal();
        return;
      }

      // Ctrl+B / Cmd+B -> Toggle Package Explorer pane
      if (
        (e.ctrlKey || e.metaKey) &&
        !e.altKey &&
        !e.shiftKey &&
        e.key.toLowerCase() === "b"
      ) {
        e.preventDefault();
        toggleExplorerCollapsed();
        return;
      }

      // Ctrl+Alt+B / Cmd+Alt+B -> Toggle Triage Panel pane
      if (
        (e.ctrlKey || e.metaKey) &&
        e.altKey &&
        !e.shiftKey &&
        e.key.toLowerCase() === "b"
      ) {
        e.preventDefault();
        toggleTriageCollapsed();
        return;
      }

      if (!store.report) return;

      const key = e.key.toLowerCase();

      // Ctrl+P / Ctrl+K -> Fuzzy File Finder (overrides Chrome Print & Omnibox)
      if (
        (e.ctrlKey || e.metaKey) &&
        !e.shiftKey &&
        !e.altKey &&
        (key === "p" || key === "k")
      ) {
        e.preventDefault();
        store.openPalette("files");
        return;
      }

      // Ctrl+Shift+O -> Symbol Outline (overrides Chrome Bookmark Manager)
      if (
        (e.ctrlKey || e.metaKey) &&
        e.shiftKey &&
        !e.altKey &&
        key === "o"
      ) {
        e.preventDefault();
        store.openPalette("symbols");
        return;
      }

      // Alt+Z -> Toggle Fullscreen / Code Focus Mode
      if (
        e.altKey &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.shiftKey &&
        e.key.toLowerCase() === "z"
      ) {
        e.preventDefault();
        toggleCodeFocusMode();
        return;
      }

      // Alt+W (NEVER Ctrl+W) -> Close active tab
      if (
        e.altKey &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.shiftKey &&
        e.key.toLowerCase() === "w"
      ) {
        if (store.activePath) {
          e.preventDefault();
          closeTab(store.activePath);
        }
        return;
      }

      // Alt+Left / Alt+Right -> Jump History Back/Forward (prevent Chrome browser navigation)
      if (
        e.altKey &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.shiftKey &&
        (e.key === "ArrowLeft" || e.key === "ArrowRight")
      ) {
        e.preventDefault();
        const detail = {
          direction: e.key === "ArrowLeft" ? "back" : "forward",
          handled: false,
        };
        window.dispatchEvent(
          new CustomEvent("charlotte:jump-history", { detail })
        );
        if (!detail.handled) {
          if (detail.direction === "back") {
            store.navigateJumpBack();
          } else {
            store.navigateJumpForward();
          }
        }
        return;
      }

      // Ctrl+Shift+F / Cmd+Shift+F -> auto-uncollapse Triage, open Global Search & focus input
      if (
        (e.ctrlKey || e.metaKey) &&
        e.shiftKey &&
        e.key.toLowerCase() === "f"
      ) {
        e.preventDefault();
        const wasCollapsed = store.triageCollapsed;
        if (wasCollapsed) {
          setTriageCollapsed(false);
        }
        store.setRightTab("search");
        setFocusedPane("triage");
        if (wasCollapsed) {
          requestAnimationFrame(() => {
            window.dispatchEvent(new CustomEvent("crx-wb:focus-global-search"));
          });
        } else {
          window.dispatchEvent(new CustomEvent("crx-wb:focus-global-search"));
        }
        return;
      }

      // Escape closes workbench overlays/drawers when focus is not inside CodeMirror search
      if (e.key === "Escape") {
        const activeEl = document.activeElement;
        if (!(activeEl instanceof Element && activeEl.closest(".cm-panels"))) {
          window.dispatchEvent(new CustomEvent("crx-wb:close-overlays"));
        }
        return;
      }

      // Skip single-key shortcuts with modifiers or while editing form inputs
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (isFormInputElement(e.target)) return;

      // Allow /, [, and ] even when focus is inside the read-only CodeMirror viewer
      const inCodeMirror = isInsideCodeMirror(e.target);

      if (e.key === "/") {
        e.preventDefault();
        const focusExplorerSearch = () => {
          const searchInput =
            document.querySelector('input[data-explorer-search="true"]') ||
            document.querySelector('input[placeholder^="Filter paths"]');
          if (searchInput instanceof HTMLInputElement) {
            searchInput.focus();
            searchInput.select();
          }
        };

        if (store.explorerCollapsed) {
          setExplorerCollapsed(false);
          setFocusedPane("explorer");
          requestAnimationFrame(focusExplorerSearch);
        } else {
          setFocusedPane("explorer");
          focusExplorerSearch();
        }
        return;
      }

      if (e.key === "[" || e.key === "]") {
        e.preventDefault();
        window.dispatchEvent(
          new CustomEvent("crx-wb:step-sink", {
            detail: { delta: e.key === "[" ? -1 : 1 },
          })
        );
        return;
      }

      if (e.key === "m") {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("charlotte:toggle-bookmark"));
        return;
      }

      if (inCodeMirror) return;

      if (e.key === "ArrowUp" || e.key === "ArrowDown") {
        e.preventDefault();
        const rowEls = Array.from(
          document.querySelectorAll("[data-file-path]")
        );
        const delta = e.key === "ArrowDown" ? 1 : -1;

        if (rowEls.length > 0) {
          const currentIdx = rowEls.findIndex(
            (el) => el.getAttribute("data-file-path") === store.activePath
          );
          const nextIdx =
            currentIdx === -1
              ? delta > 0
                ? 0
                : rowEls.length - 1
              : Math.min(rowEls.length - 1, Math.max(0, currentIdx + delta));
          const nextEl = rowEls[nextIdx];
          const nextPath = nextEl?.getAttribute("data-file-path");
          if (nextPath) {
            store.setActivePath(nextPath);
            nextEl.scrollIntoView({ block: "nearest" });
          }
          return;
        }

        const files = store.report.files ?? [];
        if (files.length === 0) return;
        const idx = files.findIndex((f) => f.path === store.activePath);
        const nextIdx =
          idx === -1
            ? delta > 0
              ? 0
              : files.length - 1
            : Math.min(files.length - 1, Math.max(0, idx + delta));
        store.setActivePath(files[nextIdx].path);
        return;
      }

      if (e.key === " " || e.code === "Space") {
        if (isInteractiveControlElement(e.target)) return;
        if (store.activePath) {
          e.preventDefault();
          store.toggleFileSelection(store.activePath);
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    closeTab,
    setExplorerCollapsed,
    setFocusedPane,
    setTriageCollapsed,
    toggleExplorerCollapsed,
    toggleCodeFocusMode,
    toggleShortcutsModal,
    toggleTriageCollapsed,
  ]);

  // Pointer-capture pane splitter handlers (local state at 60 FPS; commit to storage on pointerup)
  const startPaneResize = (side) => (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture(e.pointerId);

    const startWidth = side === "left" ? leftPaneWidth : rightPaneWidth;
    resizeSessionRef.current = {
      side,
      pointerId: e.pointerId,
      startX: e.clientX,
      startWidth,
      latestWidth: startWidth,
    };

    setActiveResizeSide(side);
    if (side === "left") {
      setLiveLeftWidth(startWidth);
    } else {
      setLiveRightWidth(startWidth);
    }
  };

  const handlePanePointerMove = (e) => {
    const session = resizeSessionRef.current;
    if (!session || session.pointerId !== e.pointerId) return;

    const dx = e.clientX - session.startX;
    if (session.side === "left") {
      const effectiveRight = triageCollapsed ? 0 : rightPaneWidth;
      const splitterOverhead = triageCollapsed ? 5 : 10;
      const dynamicMax = Math.max(
        PANE_WIDTH_LIMITS.LEFT_MIN,
        Math.min(
          PANE_WIDTH_LIMITS.LEFT_MAX,
          window.innerWidth -
            effectiveRight -
            MIN_CENTER_PANE_WIDTH -
            splitterOverhead
        )
      );
      const next = Math.round(
        Math.min(
          dynamicMax,
          Math.max(PANE_WIDTH_LIMITS.LEFT_MIN, session.startWidth + dx)
        )
      );
      session.latestWidth = next;
      setLiveLeftWidth(next);
    } else {
      const effectiveLeft = explorerCollapsed ? 0 : leftPaneWidth;
      const splitterOverhead = explorerCollapsed ? 5 : 10;
      const dynamicMax = Math.max(
        PANE_WIDTH_LIMITS.RIGHT_MIN,
        Math.min(
          PANE_WIDTH_LIMITS.RIGHT_MAX,
          window.innerWidth -
            effectiveLeft -
            MIN_CENTER_PANE_WIDTH -
            splitterOverhead
        )
      );
      const next = Math.round(
        Math.min(
          dynamicMax,
          Math.max(PANE_WIDTH_LIMITS.RIGHT_MIN, session.startWidth - dx)
        )
      );
      session.latestWidth = next;
      setLiveRightWidth(next);
    }
  };

  const finishPaneResize = (e) => {
    const session = resizeSessionRef.current;
    if (!session || session.pointerId !== e.pointerId) return;

    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }

    if (session.side === "left") {
      setLeftPaneWidth(session.latestWidth);
      setLiveLeftWidth(null);
    } else {
      setRightPaneWidth(session.latestWidth);
      setLiveRightWidth(null);
    }

    resizeSessionRef.current = null;
    setActiveResizeSide(null);
  };

  const progressPercent = Math.min(100, Math.max(0, progress?.percent ?? 0));
  const displayedLeftWidth = liveLeftWidth ?? leftPaneWidth;
  const displayedRightWidth = liveRightWidth ?? rightPaneWidth;

  const gridTemplateColumns = !explorerCollapsed && !triageCollapsed
    ? `${displayedLeftWidth}px 5px minmax(${MIN_CENTER_PANE_WIDTH}px, 1fr) 5px ${displayedRightWidth}px`
    : explorerCollapsed && !triageCollapsed
      ? `minmax(${MIN_CENTER_PANE_WIDTH}px, 1fr) 5px ${displayedRightWidth}px`
      : !explorerCollapsed && triageCollapsed
        ? `${displayedLeftWidth}px 5px minmax(${MIN_CENTER_PANE_WIDTH}px, 1fr)`
        : `minmax(${MIN_CENTER_PANE_WIDTH}px, 1fr)`;

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-wb-base text-wb-text">
      <input
        ref={archiveInputRef}
        type="file"
        accept=".crx,.zip"
        className="hidden"
        onChange={handleArchiveSelected}
      />

      <input
        ref={folderInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={handleFolderSelected}
      />

      {isDraggingFile && (
        <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center border-4 border-dashed border-wb-accent bg-wb-base/90">
          <div className="flex flex-col items-center gap-3 text-center">
            <Upload className="h-10 w-10 text-wb-accent" />
            <p className="text-lg font-semibold text-wb-text">
              Drop a .CRX, .ZIP, or Unpacked Extension Folder
            </p>
            <p className="text-xs text-wb-text-secondary">
              Zero uploads — unpacking, AST scanning, Trojan checks, and XML
              bundling stay in browser RAM
            </p>
          </div>
        </div>
      )}

      {!codeFocusMode && (
        <TopBar
          onOpenArchivePicker={openArchivePicker}
          onOpenFolderPicker={openFolderPicker}
        />
      )}

      {isAnalyzing && (
        <div className="shrink-0 border-b border-wb-border bg-wb-chrome px-4 py-1.5">
          <div className="mb-1 flex items-center justify-between text-xs text-wb-accent-text">
            <span className="flex items-center gap-2 font-medium">
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              <span>{progress?.detail || "Analyzing package..."}</span>
            </span>
            <span className="font-mono text-[11px] text-wb-text-secondary">
              {progressPercent}%
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-wb-surface">
            <div
              className="h-full bg-wb-accent transition-all duration-150"
              style={{ width: `${progressPercent}%` }}
            />
          </div>
        </div>
      )}

      {error && (
        <div className="wb-banner-danger flex shrink-0 items-center justify-between gap-3 border-x-0 border-t-0 px-4 py-2 text-xs">
          <span className="font-mono break-all">{error}</span>
          <button
            type="button"
            onClick={clearError}
            className="shrink-0 rounded p-1 transition-opacity hover:opacity-75"
            title="Dismiss error"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {!report ? (
        <main className="flex min-h-0 flex-1 items-center justify-center p-6">
          <div
            role="button"
            tabIndex={0}
            onClick={openArchivePicker}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                openArchivePicker();
              }
            }}
            className="flex w-full max-w-xl cursor-pointer flex-col items-center gap-4 rounded-xl border-2 border-dashed border-wb-border bg-wb-panel/70 px-8 py-12 text-center transition hover:border-wb-accent hover:bg-wb-panel"
          >
            <div className="flex h-14 w-14 items-center justify-center rounded-full border border-wb-accent/30 bg-wb-accent-soft text-wb-accent-text">
              <Shield className="h-7 w-7" />
            </div>
            <div>
              <h1 className="text-base font-semibold text-wb-text">
                Drop a Chrome Extension (.crx, .zip, or unpacked folder)
              </h1>
              <p className="mt-1.5 text-xs leading-relaxed text-wb-text-secondary">
                100% client-side CRX3/CRX2 unpacking, priority-grouped explorer,
                MV3 DNR ruleset auditor, vendor/locale Trojan API scanning,
                Acorn AST cross-context tracing, and Gemini XML bundling.
              </p>
            </div>
            <div className="mt-1 flex flex-wrap items-center justify-center gap-2.5">
              <button
                type="button"
                disabled={isAnalyzing}
                onClick={(e) => {
                  e.stopPropagation();
                  openArchivePicker();
                }}
                className="inline-flex items-center gap-2 rounded-md bg-wb-accent px-4 py-2 text-xs font-semibold text-white transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Upload className="h-3.5 w-3.5" />
                <span>{isAnalyzing ? "Analyzing..." : "Open .CRX / .ZIP"}</span>
              </button>

              <button
                type="button"
                disabled={isAnalyzing}
                onClick={(e) => {
                  e.stopPropagation();
                  openFolderPicker();
                }}
                className="inline-flex items-center gap-2 rounded-md border border-wb-border bg-wb-surface px-4 py-2 text-xs font-semibold text-wb-text transition-colors hover:bg-wb-elevated disabled:cursor-not-allowed disabled:opacity-50"
              >
                <FolderOpen className="h-3.5 w-3.5 text-wb-accent-text" />
                <span>Open Unpacked Folder</span>
              </button>
            </div>
          </div>
        </main>
      ) : (
        <main
          className={`grid min-h-0 flex-1 overflow-hidden ${
            activeResizeSide ? "select-none" : ""
          }`}
          style={{ gridTemplateColumns }}
        >
          {!explorerCollapsed && (
            <>
              <div
                onMouseDownCapture={() => setFocusedPane("explorer")}
                className={`relative flex min-h-0 min-w-0 flex-col overflow-hidden ${
                  focusedPane === "explorer" ? "wb-pane-focused" : ""
                }`}
              >
                {focusedPane === "explorer" && (
                  <div
                    aria-hidden="true"
                    className="wb-pane-focused pointer-events-none absolute inset-0 z-20"
                  />
                )}
                <PackageExplorer />
              </div>

              <div
                role="separator"
                aria-orientation="vertical"
                aria-label="Resize Package Explorer pane"
                title="Drag to resize · Double-click to reset pane widths"
                onPointerDown={startPaneResize("left")}
                onPointerMove={handlePanePointerMove}
                onPointerUp={finishPaneResize}
                onPointerCancel={finishPaneResize}
                onDoubleClick={resetPaneWidths}
                className={`cursor-col-resize transition-colors ${
                  activeResizeSide === "left"
                    ? "bg-wb-accent"
                    : "bg-wb-border hover:bg-wb-accent/70"
                }`}
              />
            </>
          )}

          <div
            onMouseDownCapture={() => setFocusedPane("editor")}
            className={`relative flex min-h-0 min-w-0 flex-col overflow-hidden ${
              focusedPane === "editor" ? "wb-pane-focused" : ""
            }`}
          >
            {focusedPane === "editor" && (
              <div
                aria-hidden="true"
                className="wb-pane-focused pointer-events-none absolute inset-0 z-20"
              />
            )}
            <CodeViewer />
          </div>

          {!triageCollapsed && (
            <>
              <div
                role="separator"
                aria-orientation="vertical"
                aria-label="Resize Triage Inspector pane"
                title="Drag to resize · Double-click to reset pane widths"
                onPointerDown={startPaneResize("right")}
                onPointerMove={handlePanePointerMove}
                onPointerUp={finishPaneResize}
                onPointerCancel={finishPaneResize}
                onDoubleClick={resetPaneWidths}
                className={`cursor-col-resize transition-colors ${
                  activeResizeSide === "right"
                    ? "bg-wb-accent"
                    : "bg-wb-border hover:bg-wb-accent/70"
                }`}
              />

              <div
                onMouseDownCapture={() => setFocusedPane("triage")}
                className={`relative flex min-h-0 min-w-0 flex-col overflow-hidden ${
                  focusedPane === "triage" ? "wb-pane-focused" : ""
                }`}
              >
                {focusedPane === "triage" && (
                  <div
                    aria-hidden="true"
                    className="wb-pane-focused pointer-events-none absolute inset-0 z-20"
                  />
                )}
                <TriagePanel />
              </div>
            </>
          )}
        </main>
      )}

      <StatusBar />
      <ShortcutsModal />
      <CommandPalette />
    </div>
  );
}