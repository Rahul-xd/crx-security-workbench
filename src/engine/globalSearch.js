export const SEARCH_LIMITS = {
  MAX_COUNT_PER_FILE: 200,      // Cap per-file match counting so broad queries stay <100ms
  MAX_HITS_PER_FILE: 18,        // Store up to 18 rich hit previews per file
  MAX_STORED_PREVIEWS: 1000,    // Global cap on stored hit preview objects (never starves file list)
  MAX_PREVIEW_CHARS: 180,
};

const GROUP_PRIORITY = {
  manifest_dnr: 0,
  core_scripts: 1,
  pages_styles: 2,
  vendor: 3,
  noise_assets: 4,
};

const CORE_GROUPS = new Set(["manifest_dnr", "core_scripts", "pages_styles"]);

function escapeRegexLiteral(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildSearchRegex(query, { isRegex, caseSensitive, wholeWord }) {
  const basePattern = isRegex ? query : escapeRegexLiteral(query);
  const pattern = wholeWord ? `\\b(?:${basePattern})\\b` : basePattern;
  const flags = caseSensitive ? "g" : "gi";

  try {
    return new RegExp(pattern, flags);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid regular expression: ${detail}`);
  }
}

function buildLinePreview(lineText, matchIdx, matchLen) {
  const maxChars = SEARCH_LIMITS.MAX_PREVIEW_CHARS;
  if (lineText.length <= maxChars) {
    const trimmedLeading = lineText.length - lineText.trimStart().length;
    const preview = lineText.trim();
    const start = Math.max(0, matchIdx - trimmedLeading);
    return {
      preview,
      matchStart: Math.min(preview.length, start),
      matchEnd: Math.min(preview.length, start + matchLen),
    };
  }

  const contextBefore = Math.floor((maxChars - Math.min(matchLen, 60)) / 2);
  const sliceStart = Math.max(0, matchIdx - contextBefore);
  const sliceEnd = Math.min(lineText.length, sliceStart + maxChars);

  const prefix = sliceStart > 0 ? "..." : "";
  const suffix = sliceEnd < lineText.length ? "..." : "";
  const rawSlice = lineText.slice(sliceStart, sliceEnd);
  const preview = `${prefix}${rawSlice}${suffix}`;
  const start = prefix.length + (matchIdx - sliceStart);

  return {
    preview,
    matchStart: Math.min(preview.length, Math.max(0, start)),
    matchEnd: Math.min(preview.length, Math.max(0, start + matchLen)),
  };
}

/**
 * Non-starving cross-file literal/regex search over canonical `file.content`.
 * Scans EVERY file in scope (never drops later files), caps per-file match counting at 200+
 * for Chromebook speed, and stores up to 18 rich hit previews per file (1,000 previews total).
 */
export function searchCachedFiles(files, options = {}) {
  const start = performance.now();
  const {
    query = "",
    isRegex = false,
    caseSensitive = false,
    wholeWord = false,
    scope = "all", // "all" | "selected" | "core"
    selectedPaths = null,
  } = options;

  const trimmedQuery = String(query ?? "");
  if (trimmedQuery.length === 0) {
    return {
      query: "",
      scope,
      totalMatches: 0,
      storedPreviews: 0,
      matchedFileCount: 0,
      scannedFileCount: 0,
      truncated: false,
      hasCappedFileCounts: false,
      groups: [],
      durationMs: 0,
    };
  }

  const regex = buildSearchRegex(trimmedQuery, {
    isRegex: Boolean(isRegex),
    caseSensitive: Boolean(caseSensitive),
    wholeWord: Boolean(wholeWord),
  });

  const selectedSet =
    scope === "selected"
      ? selectedPaths instanceof Set
        ? selectedPaths
        : new Set(selectedPaths ?? [])
      : null;

  const orderedFiles = [...(files ?? [])].sort((a, b) => {
    const pDiff =
      (GROUP_PRIORITY[a.priorityGroup] ?? 9) - (GROUP_PRIORITY[b.priorityGroup] ?? 9);
    if (pDiff !== 0) return pDiff;
    return (a.path || "").localeCompare(b.path || "");
  });

  const groups = [];
  let totalMatches = 0;
  let storedPreviews = 0;
  let scannedFileCount = 0;
  let previewsTruncated = false;
  let hasCappedFileCounts = false;

  for (const file of orderedFiles) {
    if (!file || file.isBinary) continue;
    if (file.skippedReason === "exceeds_single_text_limit" && !file.content) continue;
    if (!file.content || file.content.length === 0) continue;

    if (scope === "selected" && selectedSet && !selectedSet.has(file.path)) {
      continue;
    }
    if (scope === "core" && !CORE_GROUPS.has(file.priorityGroup)) {
      continue;
    }

    scannedFileCount += 1;

    const lines = file.content.split("\n");
    const hits = [];
    let totalInFile = 0;
    let countCapped = false;
    let truncatedInFile = false;
    let firstMatchLine = 1;

    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const lineText = lines[lineIdx];
      if (!lineText) continue;

      regex.lastIndex = 0;
      let match;

      while ((match = regex.exec(lineText)) !== null) {
        const matchText = match[0];
        if (matchText.length === 0) {
          regex.lastIndex += 1;
          if (regex.lastIndex > lineText.length) break;
          continue;
        }

        totalInFile += 1;
        if (totalInFile === 1) {
          firstMatchLine = lineIdx + 1;
        }

        if (
          hits.length < SEARCH_LIMITS.MAX_HITS_PER_FILE &&
          storedPreviews < SEARCH_LIMITS.MAX_STORED_PREVIEWS
        ) {
          const { preview, matchStart, matchEnd } = buildLinePreview(
            lineText,
            match.index,
            matchText.length
          );
          hits.push({
            line: lineIdx + 1,
            column: match.index + 1,
            matchText,
            preview,
            matchStart,
            matchEnd,
          });
          storedPreviews += 1;
        } else {
          truncatedInFile = true;
          if (storedPreviews >= SEARCH_LIMITS.MAX_STORED_PREVIEWS) {
            previewsTruncated = true;
          }
        }

        if (totalInFile >= SEARCH_LIMITS.MAX_COUNT_PER_FILE) {
          countCapped = true;
          hasCappedFileCounts = true;
          truncatedInFile = true;
          break;
        }
      }

      if (countCapped) {
        break;
      }
    }

    if (totalInFile > 0) {
      totalMatches += totalInFile;
      groups.push({
        file: file.path,
        contexts: file.contexts ?? ["UNKNOWN"],
        priorityGroup: file.priorityGroup ?? "noise_assets",
        totalInFile,
        countCapped,
        truncatedInFile,
        firstMatchLine,
        hits,
      });
    }
  }

  return {
    query: trimmedQuery,
    scope,
    totalMatches,
    storedPreviews,
    matchedFileCount: groups.length,
    scannedFileCount,
    truncated: previewsTruncated || hasCappedFileCounts,
    hasCappedFileCounts,
    groups,
    durationMs: Math.round(performance.now() - start),
  };
}