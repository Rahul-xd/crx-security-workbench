import { useEffect, useState } from "react";
import {
  Cpu,
  FileArchive,
  Image as ImageIcon,
  TriangleAlert,
  Copy,
  Check,
  Hash,
  Loader2,
} from "lucide-react";
import { useWorkbenchStore } from "../store/useWorkbenchStore.js";

const RASTER_EXT_RE = /\.(png|jpe?g|gif|webp|ico)$/i;
const SENSITIVE_WASM_IMPORT_RE =
  /(?:fetch|eval|xhr|socket|cookie|storage|chrome|window|dom)/i;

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

function isSupportedRasterPath(filePath) {
  if (typeof filePath !== "string" || !filePath) return false;
  const slashIdx = filePath.lastIndexOf("/");
  const dotIdx = filePath.lastIndexOf(".");
  if (dotIdx <= slashIdx + 1) return false;
  return RASTER_EXT_RE.test(filePath);
}

function identifyMagicSignature(magicHex, isWasm) {
  const hex = magicHex || "";
  if (isWasm || hex.startsWith("00 61 73 6D")) {
    return "WebAssembly Binary Module (.wasm)";
  }
  if (hex.startsWith("89 50 4E 47")) return "PNG Image";
  if (hex.startsWith("FF D8 FF")) return "JPEG Image";
  if (hex.startsWith("47 49 46 38")) return "GIF Image";
  if (hex.startsWith("52 49 46 46")) return "RIFF Container (WebP / WAV / AVI)";
  if (hex.startsWith("50 4B 03 04")) return "ZIP / Embedded Archive";
  if (hex.startsWith("25 50 44 46")) return "PDF Document";
  if (hex.startsWith("77 4F 46 32") || hex.startsWith("77 4F 46 46")) {
    return "WOFF / WOFF2 Font";
  }
  if (hex.startsWith("00 00 01 00")) return "ICO Icon";
  return hex ? "Unclassified Binary Blob" : "Magic bytes not extracted";
}

function formatBytesDetailed(bytes) {
  if (!Number.isFinite(bytes)) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KB (${bytes.toLocaleString()} B)`;
  }
  return `${(bytes / 1024 / 1024).toFixed(2)} MB (${bytes.toLocaleString()} B)`;
}

function isSensitiveWasmImport(imp) {
  const combined = `${imp?.module || ""}.${imp?.name || ""}`;
  return SENSITIVE_WASM_IMPORT_RE.test(combined);
}

export default function BinaryForensicCard({ file }) {
  const fetchBinaryPreview = useWorkbenchStore((s) => s.fetchBinaryPreview);
  const computeFileSha256 = useWorkbenchStore((s) => s.computeFileSha256);
  const cachedHash = useWorkbenchStore(
    (s) => s.fileHashesByPath[file.path] || null
  );

  const [preview, setPreview] = useState({
    status: "idle", // "idle" | "loading" | "ready" | "unavailable"
    blobUrl: null,
    reason: null,
  });
  const [imageDims, setImageDims] = useState(null);
  const [copiedSha, setCopiedSha] = useState(false);
  const [hashing, setHashing] = useState(false);
  const [hashError, setHashError] = useState(null);

  const resolvedSha256 = file.sha256 || cachedHash || null;
  const isWasmFile = Boolean(file.isWasm || /\.wasm$/i.test(file.path));
  const isRaster = !isWasmFile && isSupportedRasterPath(file.path);
  const isUninflated = file.skippedReason === "binary_magic_skipped_size";
  const wasmMeta = file.wasmMeta ?? null;

  useEffect(() => {
    setCopiedSha(false);
    setHashing(false);
    setHashError(null);
  }, [file.path]);

  // Race-proof lazy raster preview loader with guaranteed Blob URL revocation
  useEffect(() => {
    setImageDims(null);

    if (!isRaster) {
      setPreview({ status: "idle", blobUrl: null, reason: null });
      return undefined;
    }

    let cancelled = false;
    let createdUrl = null;
    setPreview({ status: "loading", blobUrl: null, reason: null });

    fetchBinaryPreview(file.path).then((res) => {
      if (cancelled) return;

      if (res?.ok && res.buffer && res.mime) {
        const blob = new Blob([res.buffer], { type: res.mime });
        createdUrl = URL.createObjectURL(blob);
        if (cancelled) {
          URL.revokeObjectURL(createdUrl);
          createdUrl = null;
          return;
        }
        setPreview({ status: "ready", blobUrl: createdUrl, reason: null });
      } else {
        setPreview({
          status: "unavailable",
          blobUrl: null,
          reason: res?.reason || "unavailable",
        });
      }
    });

    return () => {
      cancelled = true;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
        createdUrl = null;
      }
    };
  }, [file.path, isRaster, fetchBinaryPreview]);

  const handleCopySha = async () => {
    if (!resolvedSha256) return;
    const ok = await copyTextSafe(resolvedSha256);
    if (ok) {
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1400);
    }
  };

  const handleComputeSha = async () => {
    if (hashing || resolvedSha256 || isUninflated) return;
    setHashing(true);
    setHashError(null);
    const res = await computeFileSha256(file.path);
    setHashing(false);
    if (!res?.ok) {
      setHashError(res?.reason || "unavailable");
    }
  };

  const ratio =
    file.bytes > 0 && file.compressedBytes > 0
      ? `${((file.compressedBytes / file.bytes) * 100).toFixed(1)}% of uncompressed`
      : "N/A";

  const skipMagicMessage = isUninflated
    ? isWasmFile
      ? "Magic bytes & WASM sections skipped (>4 MB WASM cap — kept uninflated to save RAM)"
      : "Magic bytes skipped (>256 KB binary cap — kept uninflated to save RAM)"
    : "Not extracted (exceeded binary magic cap)";

  return (
    <div className="flex flex-1 items-start justify-center overflow-auto bg-wb-base p-5">
      <div className="w-full max-w-3xl overflow-hidden rounded-lg border border-wb-border bg-wb-panel shadow-sm">
        {/* Header */}
        <div className="flex items-center gap-3 border-b border-wb-border bg-wb-chrome px-4 py-3">
          <div
            className={
              isWasmFile
                ? "wb-badge-purple flex h-9 w-9 shrink-0 items-center justify-center rounded-md"
                : isRaster
                  ? "wb-badge-info flex h-9 w-9 shrink-0 items-center justify-center rounded-md"
                  : "wb-badge-neutral flex h-9 w-9 shrink-0 items-center justify-center rounded-md"
            }
          >
            {isWasmFile ? (
              <Cpu className="h-4 w-4" />
            ) : isRaster ? (
              <ImageIcon className="h-4 w-4" />
            ) : (
              <FileArchive className="h-4 w-4" />
            )}
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span
                className="truncate font-mono text-xs font-semibold text-wb-text"
                title={file.path}
              >
                {file.path}
              </span>
              <span
                className={
                  isWasmFile
                    ? "wb-badge-purple shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold"
                    : isRaster
                      ? "wb-badge-info shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold"
                      : "wb-badge-neutral shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold"
                }
              >
                {isWasmFile ? "WASM" : isRaster ? "IMAGE" : "BINARY"}
              </span>
            </div>
            <p className="mt-0.5 text-[11px] text-wb-text-secondary">
              {identifyMagicSignature(file.magicHex, isWasmFile)}
            </p>
          </div>
        </div>

        <div className="space-y-4 p-4">
          {/* WASM Analyst Notice */}
          {isWasmFile && (
            <div className="wb-banner-warn flex items-start gap-2 rounded-md p-2.5 text-xs">
              <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                Compiled WebAssembly payload detected (parsed statically via
                pure-JS byte reader; never instantiated). Inspect JS loaders
                invoking <span className="font-mono">WebAssembly.instantiate</span>{" "}
                or <span className="font-mono">instantiateStreaming</span> to
                verify host imports and data boundaries.
              </span>
            </div>
          )}

          {/* Lazy Raster Image Preview (<= 256 KB, strictly excluding .svg) */}
          {isRaster && (
            <div className="overflow-hidden rounded-md border border-wb-border bg-wb-base">
              <div className="flex items-center justify-between border-b border-wb-border-subtle bg-wb-chrome px-3 py-1.5 font-mono text-[10px] text-wb-text-secondary">
                <span className="font-semibold tracking-wider uppercase">
                  Raster Preview
                </span>
                <span>
                  {imageDims
                    ? `${imageDims.w} × ${imageDims.h} px`
                    : preview.status === "loading"
                      ? "Loading..."
                      : "Local blob preview"}
                </span>
              </div>

              <div className="wb-checkerboard flex min-h-[120px] items-center justify-center p-4">
                {preview.status === "loading" && (
                  <span className="inline-flex items-center gap-1.5 rounded bg-wb-elevated/90 px-2.5 py-1 font-mono text-[11px] text-wb-text-secondary">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    <span>Loading raster preview...</span>
                  </span>
                )}

                {preview.status === "ready" && preview.blobUrl && (
                  <img
                    src={preview.blobUrl}
                    alt={file.path}
                    onLoad={(e) => {
                      setImageDims({
                        w: e.currentTarget.naturalWidth,
                        h: e.currentTarget.naturalHeight,
                      });
                    }}
                    className="max-h-56 max-w-full object-contain"
                  />
                )}

                {preview.status === "unavailable" && (
                  <span className="rounded border border-wb-border bg-wb-elevated/95 px-2.5 py-1 font-mono text-[11px] text-wb-text-secondary">
                    Preview skipped (exceeded 256 KB image cap or 15 MB raster
                    cache budget)
                  </span>
                )}
              </div>
            </div>
          )}

          {/* cgit-Inspired Tabular Metadata Grid */}
          <div className="overflow-hidden rounded-md border border-wb-border">
            <table className="w-full border-collapse text-left text-xs">
              <tbody className="divide-y divide-wb-border-subtle">
                <tr>
                  <th className="w-44 bg-wb-chrome px-3 py-2 font-mono text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                    Uncompressed Size
                  </th>
                  <td className="bg-wb-base px-3 py-2 font-mono text-wb-text">
                    {formatBytesDetailed(file.bytes)}
                  </td>
                </tr>

                <tr>
                  <th className="bg-wb-chrome px-3 py-2 font-mono text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                    Compressed Size
                  </th>
                  <td className="bg-wb-base px-3 py-2 font-mono text-wb-text">
                    {formatBytesDetailed(file.compressedBytes)}{" "}
                    <span className="text-wb-text-muted">({ratio})</span>
                  </td>
                </tr>

                <tr>
                  <th className="bg-wb-chrome px-3 py-2 font-mono text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                    SHA-256
                  </th>
                  <td className="bg-wb-base px-3 py-2 font-mono text-wb-text">
                    {resolvedSha256 ? (
                      <div className="flex items-center gap-2">
                        <span className="min-w-0 flex-1 break-all text-[11px] text-wb-accent-text">
                          {resolvedSha256}
                        </span>
                        <button
                          type="button"
                          onClick={handleCopySha}
                          title="Copy full SHA-256 hash"
                          className="inline-flex shrink-0 items-center gap-1 rounded border border-wb-border bg-wb-surface px-2 py-0.5 text-[10px] font-semibold text-wb-text transition-colors hover:bg-wb-elevated"
                        >
                          {copiedSha ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-500" />
                              <span>Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3 text-wb-text-secondary" />
                              <span>Copy</span>
                            </>
                          )}
                        </button>
                      </div>
                    ) : isUninflated ? (
                      <span className="text-[11px] text-wb-text-muted">
                        Unavailable (kept uninflated to save RAM)
                      </span>
                    ) : (
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={hashing}
                          onClick={handleComputeSha}
                          className="inline-flex items-center gap-1.5 rounded border border-wb-border bg-wb-surface px-2 py-0.5 text-[11px] font-semibold text-wb-text transition-colors hover:bg-wb-elevated disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {hashing ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Hash className="h-3 w-3 text-wb-accent-text" />
                          )}
                          <span>
                            {hashing ? "Computing..." : "Compute SHA-256"}
                          </span>
                        </button>
                        {hashError && (
                          <span className="text-[10px] text-wb-text-muted">
                            ({hashError})
                          </span>
                        )}
                      </div>
                    )}
                  </td>
                </tr>

                <tr>
                  <th className="bg-wb-chrome px-3 py-2 font-mono text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                    Handling
                  </th>
                  <td className="bg-wb-base px-3 py-2 font-mono text-[11px] text-wb-text-secondary">
                    {file.skippedReason ||
                      "Binary inventoried (UTF-8 decode & XML code block skipped)"}
                  </td>
                </tr>

                <tr>
                  <th className="bg-wb-chrome px-3 py-2 font-mono text-[10px] font-semibold tracking-wider text-wb-text-muted uppercase">
                    Magic Bytes (16 B)
                  </th>
                  <td className="bg-wb-base px-3 py-2 font-mono text-[11px] tracking-wider text-wb-accent-text">
                    {file.magicHex || (
                      <span className="tracking-normal text-wb-text-muted">
                        {skipMagicMessage}
                      </span>
                    )}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          {/* Pure-JS WebAssembly Import / Export Tables */}
          {isWasmFile && wasmMeta && (
            <div className="space-y-3">
              {wasmMeta.ok ? (
                <>
                  <div className="flex flex-wrap items-center gap-2 rounded-md border border-wb-border bg-wb-chrome px-3 py-2 font-mono text-[11px]">
                    <span className="font-semibold text-wb-text">
                      WASM Static Summary
                    </span>
                    <span className="wb-badge-neutral rounded px-1.5 py-0.5 text-[10px]">
                      v{wasmMeta.version ?? 1}
                    </span>
                    <span className="wb-badge-info rounded px-1.5 py-0.5 text-[10px]">
                      Imports: {wasmMeta.importCount ?? 0}
                    </span>
                    <span className="wb-badge-purple rounded px-1.5 py-0.5 text-[10px]">
                      Exports: {wasmMeta.exportCount ?? 0}
                    </span>
                    {wasmMeta.truncated && (
                      <span
                        title="Import or export table exceeded display cap (250 entries)"
                        className="wb-badge-medium rounded px-1.5 py-0.5 text-[10px] font-semibold"
                      >
                        truncated
                      </span>
                    )}
                  </div>

                  {/* Section 2: Host Imports */}
                  <div className="overflow-hidden rounded-md border border-wb-border bg-wb-base">
                    <div className="flex items-center justify-between border-b border-wb-border-subtle bg-wb-chrome px-3 py-1.5 font-mono text-[10px] font-semibold tracking-wider text-wb-text-secondary uppercase">
                      <span>Section 2 · Host Imports</span>
                      <span>{wasmMeta.imports?.length ?? 0} shown</span>
                    </div>

                    {!wasmMeta.imports || wasmMeta.imports.length === 0 ? (
                      <div className="px-3 py-2.5 font-mono text-[11px] text-wb-text-muted">
                        No host imports declared.
                      </div>
                    ) : (
                      <div className="max-h-60 overflow-auto">
                        <table className="w-full border-collapse text-left font-mono text-[11px]">
                          <thead className="sticky top-0 bg-wb-panel text-[10px] text-wb-text-muted uppercase">
                            <tr className="border-b border-wb-border-subtle">
                              <th className="px-3 py-1.5 font-semibold">Module</th>
                              <th className="px-3 py-1.5 font-semibold">Name</th>
                              <th className="w-24 px-3 py-1.5 font-semibold">Kind</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-wb-border-subtle">
                            {wasmMeta.imports.map((imp, idx) => {
                              const sensitive = isSensitiveWasmImport(imp);
                              return (
                                <tr
                                  key={`${imp.module}-${imp.name}-${idx}`}
                                  className={
                                    sensitive
                                      ? "bg-wb-accent-soft/40"
                                      : "hover:bg-wb-panel/70"
                                  }
                                >
                                  <td className="px-3 py-1.5 text-wb-text-secondary break-all">
                                    {imp.module}
                                  </td>
                                  <td className="px-3 py-1.5 font-medium text-wb-text break-all">
                                    <span className="inline-flex items-center gap-1.5">
                                      <span>{imp.name}</span>
                                      {sensitive && (
                                        <span className="wb-badge-medium rounded px-1 py-px text-[9px] font-semibold">
                                          host-io
                                        </span>
                                      )}
                                    </span>
                                  </td>
                                  <td className="px-3 py-1.5">
                                    <span className="wb-badge-neutral rounded px-1.5 py-px text-[10px]">
                                      {imp.kind}
                                    </span>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>

                  {/* Section 7: Module Exports */}
                  <div className="overflow-hidden rounded-md border border-wb-border bg-wb-base">
                    <div className="flex items-center justify-between border-b border-wb-border-subtle bg-wb-chrome px-3 py-1.5 font-mono text-[10px] font-semibold tracking-wider text-wb-text-secondary uppercase">
                      <span>Section 7 · Module Exports</span>
                      <span>{wasmMeta.exports?.length ?? 0} shown</span>
                    </div>

                    {!wasmMeta.exports || wasmMeta.exports.length === 0 ? (
                      <div className="px-3 py-2.5 font-mono text-[11px] text-wb-text-muted">
                        No exports declared.
                      </div>
                    ) : (
                      <div className="max-h-60 overflow-auto">
                        <table className="w-full border-collapse text-left font-mono text-[11px]">
                          <thead className="sticky top-0 bg-wb-panel text-[10px] text-wb-text-muted uppercase">
                            <tr className="border-b border-wb-border-subtle">
                              <th className="px-3 py-1.5 font-semibold">Name</th>
                              <th className="w-24 px-3 py-1.5 font-semibold">Kind</th>
                              <th className="w-20 px-3 py-1.5 font-semibold">
                                #Index
                              </th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-wb-border-subtle">
                            {wasmMeta.exports.map((exp, idx) => (
                              <tr
                                key={`${exp.name}-${exp.index}-${idx}`}
                                className="hover:bg-wb-panel/70"
                              >
                                <td className="px-3 py-1.5 font-medium text-wb-text break-all">
                                  {exp.name}
                                </td>
                                <td className="px-3 py-1.5">
                                  <span className="wb-badge-neutral rounded px-1.5 py-px text-[10px]">
                                    {exp.kind}
                                  </span>
                                </td>
                                <td className="px-3 py-1.5 text-wb-text-secondary">
                                  #{exp.index}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="wb-banner-info rounded-md px-3 py-2 font-mono text-[11px]">
                  WASM section parser did not extract tables (
                  {wasmMeta.reason || "unparsed"}).
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}