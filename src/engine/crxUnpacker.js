import { unzipSync } from "fflate";
import { parseWasmBinary, WASM_PARSE_LIMITS } from "./wasmParser.js";

export const UNPACK_LIMITS = {
  MAX_HEADER_BYTES: 10 * 1024 * 1024,             // 10 MB CRX header cap
  MAX_DECLARED_ARCHIVE_BYTES: 1024 * 1024 * 1024, // 1 GB total archive ceiling (supports 250 MB+ official CRXs)
  MAX_INFLATED_BYTES: 300 * 1024 * 1024,          // 300 MB RAM safety cap on actually inflated entries
  MAX_SINGLE_TEXT_BYTES: 5 * 1024 * 1024,         // 5 MB single text file skip cap
  MAX_BINARY_MAGIC_BYTES: 256 * 1024,             // 256 KB cap for inflating non-WASM binaries
  MAX_WASM_PARSE_BYTES: WASM_PARSE_LIMITS.MAX_BYTES, // 4 MB temporary inflation cap for WASM metadata parsing
  MAX_RASTER_PREVIEW_BYTES: 256 * 1024,           // 256 KB max single raster image preview
  MAX_RASTER_PREVIEW_TOTAL_BYTES: 15 * 1024 * 1024, // 15 MB cumulative raster preview buffer cap
  MAX_ENTRIES: 15000,
  MAX_INFLATED_RATIO: 200,                        // Blocks decompression bombs (>200x on >512 KB inflated entries)
};

const RATIO_CHECK_MIN_BYTES = 512 * 1024;
const MAX_MANIFEST_PEEK_BYTES = 2 * 1024 * 1024;
const TEXT_EXT_RE = /\.(js|mjs|cjs|json|html|htm|css|ts|jsx|tsx|xml|txt|md|svg|map|yaml|yml)$/i;
const WASM_EXT_RE = /\.wasm$/i;
const MACOS_GARBAGE_RE = /(?:^|\/)(?:__MACOSX(?:\/|$)|\.DS_Store$|Thumbs\.db$)/i;
const RESERVED_PATH_SEGMENTS = new Set(["__proto__", "prototype", "constructor"]);

// Strictly raster image formats for lazy worker-backed preview (excludes .svg)
const RASTER_MIME_BY_EXT = new Map([
  [".png", "image/png"],
  [".jpg", "image/jpeg"],
  [".jpeg", "image/jpeg"],
  [".gif", "image/gif"],
  [".webp", "image/webp"],
  [".ico", "image/x-icon"],
]);

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const BASE64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (let i = 0; i < alphabet.length; i++) {
    table[alphabet.charCodeAt(i)] = i;
  }
  return table;
})();

function rotr(value, bits) {
  return (value >>> bits) | (value << (32 - bits));
}

/**
 * In-place pure-JS SHA-256: hashes full 64-byte blocks directly from `bytes`
 * and allocates only a single 128-byte scratch buffer for the final 1-2 padded blocks.
 */
function pureJsSha256Hex(bytes) {
  const len = bytes.byteLength;
  const fullBlocksLen = len - (len % 64);
  const tailLen = len - fullBlocksLen;
  const tailTotalLen = tailLen + 9 <= 64 ? 64 : 128;

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  const processBlock = (view, offset) => {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  };

  if (fullBlocksLen > 0) {
    const inputView = new DataView(bytes.buffer, bytes.byteOffset, fullBlocksLen);
    for (let offset = 0; offset < fullBlocksLen; offset += 64) {
      processBlock(inputView, offset);
    }
  }

  const tail = new Uint8Array(128);
  if (tailLen > 0) {
    tail.set(bytes.subarray(fullBlocksLen), 0);
  }
  tail[tailLen] = 0x80;

  const tailView = new DataView(tail.buffer);
  const totalBits = len * 8;
  const highBits = Math.floor(totalBits / 0x100000000);
  const lowBits = totalBits >>> 0;
  tailView.setUint32(tailTotalLen - 8, highBits, false);
  tailView.setUint32(tailTotalLen - 4, lowBits, false);

  for (let offset = 0; offset < tailTotalLen; offset += 64) {
    processBlock(tailView, offset);
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, "0"))
    .join("");
}

/**
 * Computes lowercase SHA-256 hex using Web Crypto when available,
 * falling back to in-place pure-JS SHA-256 on opaque file:// origins.
 */
export async function sha256Hex(bufferOrBytes) {
  const bytes =
    bufferOrBytes instanceof Uint8Array
      ? bufferOrBytes
      : new Uint8Array(bufferOrBytes);

  if (
    globalThis.crypto &&
    globalThis.crypto.subtle &&
    typeof globalThis.crypto.subtle.digest === "function"
  ) {
    try {
      const digestBuf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
      const digestBytes = new Uint8Array(digestBuf);
      let hex = "";
      for (let i = 0; i < digestBytes.length; i++) {
        hex += digestBytes[i].toString(16).padStart(2, "0");
      }
      return hex;
    } catch {
      // Fall through to pure-JS implementation on restricted/opaque origins
    }
  }

  return pureJsSha256Hex(bytes);
}

/**
 * Maps 16 raw bytes (32 hex nibbles 0-f) to a 32-character Chrome Extension ID (a-p).
 */
export function bytesToChromeExtensionId(bytes16) {
  if (!bytes16 || typeof bytes16.length !== "number" || bytes16.length < 16) {
    return null;
  }

  let id = "";
  for (let i = 0; i < 16; i++) {
    const b = bytes16[i] & 0xff;
    id += String.fromCharCode(97 + ((b >>> 4) & 0x0f));
    id += String.fromCharCode(97 + (b & 0x0f));
  }
  return id;
}

/**
 * Derives a 32-char Chrome Extension ID from raw DER SubjectPublicKeyInfo bytes.
 */
export async function deriveExtensionIdFromPublicKey(derBytes) {
  const bytes =
    derBytes instanceof Uint8Array
      ? derBytes
      : derBytes instanceof ArrayBuffer
        ? new Uint8Array(derBytes)
        : null;

  if (!bytes || bytes.byteLength === 0) return null;

  const hex = await sha256Hex(bytes);
  if (typeof hex !== "string" || hex.length < 32) return null;

  const first16 = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    first16[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytesToChromeExtensionId(first16);
}

/**
 * Pure-JS strict Base64 decoder (ignores ASCII whitespace; returns null on invalid input).
 */
function decodeBase64ToBytes(raw) {
  if (typeof raw !== "string") return null;
  const cleaned = raw.replace(/\s+/g, "");
  if (cleaned.length === 0 || cleaned.length % 4 === 1) return null;

  const padded =
    cleaned.length % 4 === 0
      ? cleaned
      : cleaned + "=".repeat(4 - (cleaned.length % 4));

  let padCount = 0;
  if (padded.endsWith("==")) padCount = 2;
  else if (padded.endsWith("=")) padCount = 1;

  const outLen = (padded.length / 4) * 3 - padCount;
  if (outLen <= 0) return null;

  const out = new Uint8Array(outLen);
  let outPos = 0;

  for (let i = 0; i < padded.length; i += 4) {
    const c0 = padded.charCodeAt(i);
    const c1 = padded.charCodeAt(i + 1);
    const c2 = padded.charCodeAt(i + 2);
    const c3 = padded.charCodeAt(i + 3);

    const v0 = c0 < 128 ? BASE64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? BASE64_LOOKUP[c1] : -1;
    const isPad2 = c2 === 61; // '='
    const isPad3 = c3 === 61;
    const v2 = isPad2 ? 0 : c2 < 128 ? BASE64_LOOKUP[c2] : -1;
    const v3 = isPad3 ? 0 : c3 < 128 ? BASE64_LOOKUP[c3] : -1;

    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    if ((isPad2 && !isPad3) || ((isPad2 || isPad3) && i + 4 < padded.length)) {
      return null;
    }

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outPos < outLen) out[outPos++] = (triple >>> 16) & 0xff;
    if (outPos < outLen) out[outPos++] = (triple >>> 8) & 0xff;
    if (outPos < outLen) out[outPos++] = triple & 0xff;
  }

  return out;
}

/**
 * Derives a Chrome Extension ID from a Base64-encoded `manifest.key` string.
 */
export async function deriveExtensionIdFromBase64Key(base64Key) {
  const derBytes = decodeBase64ToBytes(base64Key);
  if (!derBytes || derBytes.byteLength === 0) return null;
  return deriveExtensionIdFromPublicKey(derBytes);
}

/**
 * Bounds-checked Protobuf varint reader (max 10 bytes).
 */
function readProtoVarint(u8, start, end) {
  let pos = start;
  let value = 0;
  let mult = 1;

  for (let i = 0; i < 10; i++) {
    if (pos >= end) return null;
    const b = u8[pos++];
    if (i < 7) {
      value += (b & 0x7f) * mult;
      mult *= 128;
    }
    if ((b & 0x80) === 0) {
      return { value, nextOffset: pos };
    }
  }
  return null;
}

/**
 * Bounds-checked Protobuf wire-type scanner invoking `onLengthDelimited(fieldNumber, slice)`.
 */
function scanProtoLengthFields(u8, start, end, onLengthDelimited) {
  let pos = start;
  let fieldsSeen = 0;

  while (pos < end && fieldsSeen < 256) {
    const tagRes = readProtoVarint(u8, pos, end);
    if (!tagRes || tagRes.value === 0) break;
    pos = tagRes.nextOffset;
    fieldsSeen += 1;

    const wireType = tagRes.value & 7;
    const fieldNumber = Math.floor(tagRes.value / 8);

    if (wireType === 0) {
      const valRes = readProtoVarint(u8, pos, end);
      if (!valRes) break;
      pos = valRes.nextOffset;
    } else if (wireType === 1) {
      if (pos + 8 > end) break;
      pos += 8;
    } else if (wireType === 2) {
      const lenRes = readProtoVarint(u8, pos, end);
      if (!lenRes || lenRes.value < 0 || lenRes.nextOffset + lenRes.value > end) break;
      const slice = u8.subarray(lenRes.nextOffset, lenRes.nextOffset + lenRes.value);
      pos = lenRes.nextOffset + lenRes.value;
      onLengthDelimited(fieldNumber, slice);
    } else if (wireType === 5) {
      if (pos + 4 > end) break;
      pos += 4;
    } else {
      break;
    }
  }
}

/**
 * Extracts a 32-char Chrome Extension ID from a CRX3 Protobuf `CrxFileHeader`:
 * 1) Prefers field 10000 (`signed_header_data`) -> nested `SignedData` field 1 (`crx_id`, 16 bytes)
 * 2) Falls back to `sha256_with_rsa` (field 2) / `sha256_with_ecdsa` (field 3) -> `public_key` (field 1)
 */
async function extractCrx3ExtensionId(headerBytes) {
  if (!headerBytes || headerBytes.byteLength === 0) return null;

  let signedHeaderData = null;
  let fallbackPubKey = null;

  scanProtoLengthFields(headerBytes, 0, headerBytes.byteLength, (fieldNumber, slice) => {
    if (fieldNumber === 10000 && !signedHeaderData) {
      signedHeaderData = slice;
    } else if ((fieldNumber === 2 || fieldNumber === 3) && !fallbackPubKey) {
      scanProtoLengthFields(slice, 0, slice.byteLength, (proofField, proofSlice) => {
        if (proofField === 1 && !fallbackPubKey && proofSlice.byteLength > 0) {
          fallbackPubKey = proofSlice;
        }
      });
    }
  });

  if (signedHeaderData) {
    let crxIdBytes = null;
    scanProtoLengthFields(
      signedHeaderData,
      0,
      signedHeaderData.byteLength,
      (signedField, signedSlice) => {
        if (signedField === 1 && signedSlice.byteLength === 16 && !crxIdBytes) {
          crxIdBytes = signedSlice;
        }
      }
    );
    if (crxIdBytes) {
      return bytesToChromeExtensionId(crxIdBytes);
    }
  }

  if (fallbackPubKey) {
    return deriveExtensionIdFromPublicKey(fallbackPubKey);
  }

  return null;
}

export function stripBom(text) {
  if (typeof text !== "string" || text.length === 0) return "";
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

export function isTextExtension(filePath) {
  if (!filePath || WASM_EXT_RE.test(filePath)) return false;
  return TEXT_EXT_RE.test(filePath);
}

/**
 * Returns MIME type for supported raster image extensions (strictly excluding .svg),
 * or null if the path is not a supported raster image.
 */
export function getRasterMimeType(filePath) {
  if (typeof filePath !== "string" || filePath.length === 0) return null;
  const slashIdx = filePath.lastIndexOf("/");
  const dotIdx = filePath.lastIndexOf(".");
  if (dotIdx <= slashIdx + 0) return null;
  const ext = filePath.slice(dotIdx).toLowerCase();
  return RASTER_MIME_BY_EXT.get(ext) ?? null;
}

function bytesToHexSpaced(uint8Array, maxBytes = 16) {
  const count = Math.min(uint8Array.byteLength, maxBytes);
  const parts = [];
  for (let i = 0; i < count; i++) {
    parts.push(uint8Array[i].toString(16).padStart(2, "0").toUpperCase());
  }
  return parts.join(" ");
}

function hasBinaryNullBytes(uint8Array) {
  const sampleLen = Math.min(uint8Array.byteLength, 512);
  for (let i = 0; i < sampleLen; i++) {
    if (uint8Array[i] === 0) return true;
  }
  return false;
}

/**
 * Normalizes archive/folder entry paths and rejects unsafe traversal (`..`),
 * NUL bytes (`\0`), or prototype-polluting segments (`__proto__`, `prototype`, `constructor`).
 */
function sanitizeEntryPath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0 || rawPath.includes("\0")) {
    return null;
  }

  const rawSegments = rawPath.replace(/\\/g, "/").split("/");
  const cleanSegments = [];

  for (let i = 0; i < rawSegments.length; i++) {
    const seg = rawSegments[i];
    if (!seg || seg === ".") continue;
    if (seg === ".." || RESERVED_PATH_SEGMENTS.has(seg)) {
      return null;
    }
    cleanSegments.push(seg);
  }

  return cleanSegments.length > 0 ? cleanSegments.join("/") : null;
}

function assertSafeInflationRatio(path, inflatedBytes, compressedBytes) {
  if (
    inflatedBytes > RATIO_CHECK_MIN_BYTES &&
    compressedBytes > 0 &&
    inflatedBytes / compressedBytes > UNPACK_LIMITS.MAX_INFLATED_RATIO
  ) {
    throw new Error(
      `Suspicious decompression ratio (${Math.round(inflatedBytes / compressedBytes)}x) on "${path}" (possible ZIP bomb).`
    );
  }
}

/**
 * Lightweight local JSONC comment + trailing-comma stripper for manifest peek
 * (avoids circular imports with manifestAuditor.js).
 */
function stripJsoncCommentsAndTrailingCommas(text) {
  let out = "";
  let inString = false;
  let escapeNext = false;
  const len = text.length;

  for (let i = 0; i < len; i++) {
    const ch = text[i];
    const next = i + 1 < len ? text[i + 1] : "";

    if (inString) {
      out += ch;
      if (escapeNext) {
        escapeNext = false;
      } else if (ch === "\\") {
        escapeNext = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < len && text[i] !== "\n" && text[i] !== "\r") i++;
      if (i < len) out += text[i];
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < len && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i += 1;
      continue;
    }

    out += ch;
  }

  let cleaned = "";
  inString = false;
  escapeNext = false;
  const outLen = out.length;

  for (let i = 0; i < outLen; i++) {
    const ch = out[i];
    if (inString) {
      cleaned += ch;
      if (escapeNext) {
        escapeNext = false;
      } else if (ch === "\\") {
        escapeNext = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < outLen && /\s/.test(out[j])) j++;
      if (j < outLen && (out[j] === "}" || out[j] === "]")) {
        continue;
      }
    }

    cleaned += ch;
  }

  return cleaned;
}

/**
 * Extracts sanitized `declarative_net_request.rule_resources[].path` entries from raw
 * `manifest.json` text (tolerating JSONC comments and trailing commas).
 * Reusable by both `unpackCrx()` and unpacked-folder ingestion in `App.jsx`.
 */
export function extractDnrPathsFromManifestText(rawText) {
  if (typeof rawText !== "string" || rawText.trim().length === 0) {
    return [];
  }

  const cleanText = stripBom(rawText);
  let parsed = null;
  try {
    parsed = JSON.parse(cleanText);
  } catch {
    try {
      parsed = JSON.parse(stripJsoncCommentsAndTrailingCommas(cleanText));
    } catch {
      return [];
    }
  }

  const resources = parsed?.declarative_net_request?.rule_resources;
  if (!Array.isArray(resources) || resources.length === 0) {
    return [];
  }

  const paths = [];
  const seen = new Set();
  for (let i = 0; i < resources.length; i++) {
    const rawPath = resources[i]?.path;
    if (typeof rawPath !== "string") continue;
    const sanitized = sanitizeEntryPath(rawPath);
    if (sanitized && !seen.has(sanitized)) {
      seen.add(sanitized);
      paths.push(sanitized);
    }
  }

  return paths;
}

/**
 * Fast pre-pass peeking only at root `manifest.json` or single-wrapper `<dir>/manifest.json`
 * (<= 2 MB) so extensionless MV3 DNR ruleset files (e.g., UUID filenames) are inflated as text.
 */
function peekDnrForceTextPaths(zipSlice) {
  const forceTextPaths = new Set();
  const candidates = [];

  try {
    const peeked = unzipSync(zipSlice, {
      filter(entry) {
        if (typeof entry.name !== "string" || entry.name.endsWith("/")) return false;
        const clean = sanitizeEntryPath(entry.name);
        if (!clean) return false;

        const segments = clean.split("/");
        const isRootManifest = segments.length === 1 && segments[0] === "manifest.json";
        const isWrappedManifest = segments.length === 2 && segments[1] === "manifest.json";
        if (!isRootManifest && !isWrappedManifest) return false;

        const origSize = Math.max(0, Number(entry.originalSize) || 0);
        const compSize = Math.max(0, Number(entry.size) || 0);
        if (origSize > MAX_MANIFEST_PEEK_BYTES) return false;
        if (
          origSize > RATIO_CHECK_MIN_BYTES &&
          compSize > 0 &&
          origSize / compSize > UNPACK_LIMITS.MAX_INFLATED_RATIO
        ) {
          return false;
        }

        candidates.push({
          rawName: entry.name,
          cleanPath: clean,
          wrapperPrefix: isWrappedManifest ? `${segments[0]}/` : "",
          isRoot: isRootManifest,
        });
        return true;
      },
    });

    if (candidates.length === 0) {
      return forceTextPaths;
    }

    candidates.sort((a, b) => (a.isRoot === b.isRoot ? 0 : a.isRoot ? -1 : 1));
    const chosen = candidates[0];
    const manifestBytes =
      Object.hasOwn(peeked, chosen.rawName) && peeked[chosen.rawName] instanceof Uint8Array
        ? peeked[chosen.rawName]
        : null;

    if (!manifestBytes || manifestBytes.byteLength > MAX_MANIFEST_PEEK_BYTES) {
      return forceTextPaths;
    }

    const decoder = new TextDecoder("utf-8", { fatal: false });
    const dnrPaths = extractDnrPathsFromManifestText(decoder.decode(manifestBytes));

    for (let i = 0; i < dnrPaths.length; i++) {
      const p = dnrPaths[i];
      forceTextPaths.add(p);
      if (chosen.wrapperPrefix) {
        const wrapped = sanitizeEntryPath(`${chosen.wrapperPrefix}${p}`);
        if (wrapped) forceTextPaths.add(wrapped);
      }
    }
  } catch {
    // Let the main unzipSync pass surface any structural archive errors
  }

  return forceTextPaths;
}

/**
 * Strips a redundant single top-level wrapper folder (common in GitHub/macOS ZIPs
 * and unpacked folder drops) while ignoring __MACOSX/.DS_Store artifacts during detection.
 */
export function stripCommonWrapperDir(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { entries, strippedWrapperDir: null };
  }

  const meaningful = entries.filter((e) => !MACOS_GARBAGE_RE.test(e.path));
  if (meaningful.length === 0) {
    return { entries, strippedWrapperDir: null };
  }

  if (meaningful.some((e) => e.path === "manifest.json")) {
    return { entries, strippedWrapperDir: null };
  }

  const firstSegments = new Set();
  for (const e of meaningful) {
    const slashIdx = e.path.indexOf("/");
    if (slashIdx <= 0) {
      return { entries, strippedWrapperDir: null };
    }
    firstSegments.add(e.path.slice(0, slashIdx));
    if (firstSegments.size > 1) {
      return { entries, strippedWrapperDir: null };
    }
  }

  const [wrapperName] = firstSegments;
  const prefix = `${wrapperName}/`;

  const stripped = [];
  for (const e of entries) {
    if (e.path.startsWith(prefix)) {
      const nextPath = e.path.slice(prefix.length);
      if (nextPath) {
        stripped.push({ ...e, path: nextPath });
      }
    } else if (!MACOS_GARBAGE_RE.test(e.path)) {
      stripped.push(e);
    }
  }

  return {
    entries: stripped,
    strippedWrapperDir: wrapperName,
  };
}

function remapPreviewMapForWrapperDir(rawMap, strippedWrapperDir) {
  if (!strippedWrapperDir || rawMap.size === 0) return rawMap;
  const prefix = `${strippedWrapperDir}/`;
  const remapped = new Map();
  for (const [key, value] of rawMap.entries()) {
    const nextKey = key.startsWith(prefix) ? key.slice(prefix.length) : key;
    if (nextKey) {
      remapped.set(nextKey, value);
    }
  }
  return remapped;
}

function findZipOffset(buf) {
  if (buf.byteLength < 16) {
    throw new Error("File is too small to be a valid CRX or ZIP archive.");
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  // Standard ZIP archive starts with PK\x03\x04
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    return { offset: 0, format: "ZIP", headerBytes: null, pubKeyBytes: null };
  }

  const magic = String.fromCharCode(buf[0], buf[1], buf[2], buf[3]);
  if (magic !== "Cr24") {
    throw new Error(`Unsupported file signature "${magic}". Expected CRX ("Cr24") or ZIP.`);
  }

  const version = view.getUint32(4, true);

  if (version === 3) {
    const headerLen = view.getUint32(8, true);
    const offset = 12 + headerLen;
    if (headerLen > UNPACK_LIMITS.MAX_HEADER_BYTES || offset >= buf.byteLength) {
      throw new Error(`Invalid CRX3 header length (${headerLen} bytes).`);
    }
    return {
      offset,
      format: "CRX3",
      headerBytes: buf.subarray(12, offset),
      pubKeyBytes: null,
    };
  }

  if (version === 2) {
    const pubKeyLen = view.getUint32(8, true);
    const sigLen = view.getUint32(12, true);
    const offset = 16 + pubKeyLen + sigLen;
    if (pubKeyLen + sigLen > UNPACK_LIMITS.MAX_HEADER_BYTES || offset >= buf.byteLength) {
      throw new Error("Invalid CRX2 header lengths.");
    }
    return {
      offset,
      format: "CRX2",
      headerBytes: null,
      pubKeyBytes: pubKeyLen > 0 ? buf.subarray(16, 16 + pubKeyLen) : null,
    };
  }

  throw new Error(`Unsupported CRX version: ${version}`);
}

/**
 * Unpacks a CRX3, CRX2, or ZIP archive with CRX3/CRX2 Extension ID derivation,
 * manifest-first DNR peek, selective decompression (inflating <=4 MB .wasm temporarily
 * for metadata extraction without retaining raw WASM bytes, keeping >256 KB non-WASM
 * binaries and >5 MB text files uninflated), worker-only raster preview buffering
 * (<=256 KB per image, <=15 MB cumulative), ZIP-bomb guards, and path hardening.
 */
export async function unpackCrx(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const sha256 = await sha256Hex(bytes);
  const { offset, format, headerBytes, pubKeyBytes } = findZipOffset(bytes);

  let extensionId = null;
  let extensionIdSource = null;
  if (format === "CRX3" && headerBytes) {
    extensionId = await extractCrx3ExtensionId(headerBytes);
    if (extensionId) extensionIdSource = "crx3-header";
  } else if (format === "CRX2" && pubKeyBytes) {
    extensionId = await deriveExtensionIdFromPublicKey(pubKeyBytes);
    if (extensionId) extensionIdSource = "crx2-pubkey";
  }

  const zipSlice = bytes.subarray(offset);

  // Fast manifest peek so extensionless MV3 DNR rulesets inflate as text up to 5 MB
  const forceTextPaths = peekDnrForceTextPaths(zipSlice);

  const inventoryMap = new Map();
  let entryCount = 0;
  let declaredTotalBytes = 0;
  let plannedInflateBytes = 0;

  const unzipped = unzipSync(zipSlice, {
    filter(entry) {
      if (typeof entry.name !== "string" || entry.name.endsWith("/")) return false;

      entryCount += 1;
      if (entryCount > UNPACK_LIMITS.MAX_ENTRIES) {
        throw new Error(`Archive exceeds maximum entry limit (${UNPACK_LIMITS.MAX_ENTRIES}).`);
      }

      const path = sanitizeEntryPath(entry.name);
      if (!path) return false;

      const origSize = Math.max(0, Number(entry.originalSize) || 0);
      const compSize = Math.max(0, Number(entry.size) || 0);

      declaredTotalBytes += origSize;
      if (declaredTotalBytes > UNPACK_LIMITS.MAX_DECLARED_ARCHIVE_BYTES) {
        throw new Error(
          "Archive exceeds 1 GB declared total archive ceiling (possible ZIP bomb)."
        );
      }

      const isWasm = WASM_EXT_RE.test(path);
      const isForcedText = forceTextPaths.has(path);
      const isTextCandidate = isForcedText || (!isWasm && TEXT_EXT_RE.test(path));

      if (isTextCandidate) {
        if (origSize > UNPACK_LIMITS.MAX_SINGLE_TEXT_BYTES) {
          inventoryMap.set(path, {
            rawName: entry.name,
            path,
            isBinary: false,
            isWasm: false,
            bytes: origSize,
            compressedBytes: compSize,
            skippedReason: "exceeds_single_text_limit",
            willInflate: false,
          });
          return false;
        }

        assertSafeInflationRatio(path, origSize, compSize);

        if (plannedInflateBytes + origSize > UNPACK_LIMITS.MAX_INFLATED_BYTES) {
          throw new Error(
            "Archive exceeds 300 MB inflated RAM safety limit (possible ZIP bomb)."
          );
        }
        plannedInflateBytes += origSize;

        inventoryMap.set(path, {
          rawName: entry.name,
          path,
          isBinary: false,
          isWasm: false,
          bytes: origSize,
          compressedBytes: compSize,
          skippedReason: null,
          willInflate: true,
        });
        return true;
      }

      const basename = path.slice(path.lastIndexOf("/") + 1);
      const isExtensionless = !basename.includes(".");

      // Small extensionless files (<= 256 KB) inflate provisionally as text so NUL-byte sniffing classifies them
      if (isExtensionless) {
        if (
          origSize > UNPACK_LIMITS.MAX_BINARY_MAGIC_BYTES ||
          plannedInflateBytes + origSize > UNPACK_LIMITS.MAX_INFLATED_BYTES
        ) {
          inventoryMap.set(path, {
            rawName: entry.name,
            path,
            isBinary: true,
            isWasm: false,
            bytes: origSize,
            compressedBytes: compSize,
            skippedReason: "binary_magic_skipped_size",
            willInflate: false,
          });
          return false;
        }

        assertSafeInflationRatio(path, origSize, compSize);
        plannedInflateBytes += origSize;

        inventoryMap.set(path, {
          rawName: entry.name,
          path,
          isBinary: false,
          isWasm: false,
          bytes: origSize,
          compressedBytes: compSize,
          skippedReason: null,
          willInflate: true,
        });
        return true;
      }

      // Allow <= 4 MB .wasm binaries to inflate temporarily for pure-JS section parsing;
      // keep non-WASM binaries capped at <= 256 KB
      const binaryInflateCap = isWasm
        ? UNPACK_LIMITS.MAX_WASM_PARSE_BYTES
        : UNPACK_LIMITS.MAX_BINARY_MAGIC_BYTES;

      if (
        origSize > binaryInflateCap ||
        plannedInflateBytes + origSize > UNPACK_LIMITS.MAX_INFLATED_BYTES
      ) {
        inventoryMap.set(path, {
          rawName: entry.name,
          path,
          isBinary: true,
          isWasm,
          bytes: origSize,
          compressedBytes: compSize,
          skippedReason: "binary_magic_skipped_size",
          willInflate: false,
        });
        return false;
      }

      assertSafeInflationRatio(path, origSize, compSize);
      plannedInflateBytes += origSize;

      inventoryMap.set(path, {
        rawName: entry.name,
        path,
        isBinary: true,
        isWasm,
        bytes: origSize,
        compressedBytes: compSize,
        skippedReason: null,
        willInflate: true,
      });
      return true;
    },
  });

  // Verify actual post-inflation byte total against forged central-directory sizes
  let actualTotalInflated = 0;
  for (const rawKey of Object.keys(unzipped)) {
    if (!Object.hasOwn(unzipped, rawKey)) continue;
    const data = unzipped[rawKey];
    if (!(data instanceof Uint8Array)) continue;
    actualTotalInflated += data.byteLength;
    if (actualTotalInflated > UNPACK_LIMITS.MAX_INFLATED_BYTES) {
      throw new Error(
        "Decompressed archive payload exceeded 300 MB RAM safety limit (possible ZIP bomb)."
      );
    }
  }

  const decoder = new TextDecoder("utf-8", { fatal: false });
  const rawEntries = [];
  const rawBinaryPreviewMap = new Map();
  let cumulativeRasterPreviewBytes = 0;

  for (const meta of inventoryMap.values()) {
    const rawData =
      Object.hasOwn(unzipped, meta.rawName) && unzipped[meta.rawName] instanceof Uint8Array
        ? unzipped[meta.rawName]
        : null;

    if (rawData) {
      assertSafeInflationRatio(meta.path, rawData.byteLength, meta.compressedBytes);
    }

    const actualBytes = rawData ? rawData.byteLength : meta.bytes;
    const detectedBinary =
      meta.isBinary || (rawData !== null && hasBinaryNullBytes(rawData));

    if (detectedBinary) {
      const magicHex = rawData ? bytesToHexSpaced(rawData, 16) : "";
      const isWasmMagic = magicHex.startsWith("00 61 73 6D");
      const isWasm = meta.isWasm || isWasmMagic;

      let wasmMeta = null;
      let entrySha256 = null;

      if (rawData) {
        if (isWasm && rawData.byteLength <= UNPACK_LIMITS.MAX_WASM_PARSE_BYTES) {
          wasmMeta = parseWasmBinary(rawData);
        }

        // Precompute SHA-256 for inflated binaries (<=4 MB WASM / <=256 KB binaries)
        // so binary hashes are immediately available without retaining raw bytes in RAM
        entrySha256 = await sha256Hex(rawData);

        // Retain <=256 KB raster image buffers in worker-only preview map (<=15 MB cumulative; excludes .svg)
        const rasterMime = getRasterMimeType(meta.path);
        if (
          rasterMime &&
          rawData.byteLength <= UNPACK_LIMITS.MAX_RASTER_PREVIEW_BYTES &&
          cumulativeRasterPreviewBytes + rawData.byteLength <=
            UNPACK_LIMITS.MAX_RASTER_PREVIEW_TOTAL_BYTES
        ) {
          rawBinaryPreviewMap.set(meta.path, {
            bytes: rawData,
            mime: rasterMime,
          });
          cumulativeRasterPreviewBytes += rawData.byteLength;
        }

        // Release temporary inflated buffer reference immediately (especially <=4 MB .wasm)
        delete unzipped[meta.rawName];
      }

      rawEntries.push({
        path: meta.path,
        isBinary: true,
        isWasm,
        bytes: actualBytes,
        compressedBytes: meta.compressedBytes,
        magicHex,
        wasmMeta,
        sha256: entrySha256,
        content: null,
        skippedReason: meta.skippedReason,
      });
    } else if (
      meta.skippedReason === "exceeds_single_text_limit" ||
      actualBytes > UNPACK_LIMITS.MAX_SINGLE_TEXT_BYTES
    ) {
      if (rawData) delete unzipped[meta.rawName];
      rawEntries.push({
        path: meta.path,
        isBinary: false,
        isWasm: false,
        bytes: actualBytes,
        compressedBytes: meta.compressedBytes,
        magicHex: "",
        wasmMeta: null,
        sha256: null,
        content: null,
        skippedReason: "exceeds_single_text_limit",
      });
    } else {
      const decoded = rawData ? stripBom(decoder.decode(rawData)) : "";
      if (rawData) delete unzipped[meta.rawName];
      rawEntries.push({
        path: meta.path,
        isBinary: false,
        isWasm: false,
        bytes: actualBytes,
        compressedBytes: meta.compressedBytes,
        magicHex: "",
        wasmMeta: null,
        sha256: null,
        content: decoded,
        skippedReason: meta.skippedReason,
      });
    }
  }

  const { entries, strippedWrapperDir } = stripCommonWrapperDir(rawEntries);
  const binaryPreviewMap = remapPreviewMapForWrapperDir(
    rawBinaryPreviewMap,
    strippedWrapperDir
  );
  entries.sort((a, b) => a.path.localeCompare(b.path));

  return {
    format,
    sha256,
    extensionId,
    extensionIdSource,
    packageBytes: bytes.byteLength,
    strippedWrapperDir,
    entries,
    binaryPreviewMap,
  };
}

/**
 * Normalizes pre-read unpacked folder descriptors into the exact unpackCrx() output contract.
 * Supports full ArrayBuffer payloads for <=4 MB .wasm and <=256 KB raster images (<=15 MB cumulative).
 */
export async function prepareFolderEntries(rawFolderEntries) {
  if (!Array.isArray(rawFolderEntries) || rawFolderEntries.length === 0) {
    throw new Error("Selected folder is empty or contains no readable files.");
  }

  if (rawFolderEntries.length > UNPACK_LIMITS.MAX_ENTRIES) {
    throw new Error(`Folder exceeds maximum entry limit (${UNPACK_LIMITS.MAX_ENTRIES}).`);
  }

  const decoder = new TextDecoder("utf-8", { fatal: false });
  const rawEntries = [];
  const rawBinaryPreviewMap = new Map();
  let cumulativeRasterPreviewBytes = 0;
  let totalBytes = 0;
  let totalLoadedBytes = 0;

  for (const item of rawFolderEntries) {
    const path = sanitizeEntryPath(item?.path);
    if (!path) continue;

    const declaredBytes = Math.max(0, Number(item.bytes) || 0);
    totalBytes += declaredBytes;
    if (totalBytes > UNPACK_LIMITS.MAX_DECLARED_ARCHIVE_BYTES) {
      throw new Error("Folder exceeds 1 GB total archive safety limit.");
    }

    const bufBytes =
      item.buffer instanceof ArrayBuffer
        ? new Uint8Array(item.buffer)
        : item.buffer instanceof Uint8Array
          ? item.buffer
          : null;

    if (bufBytes) {
      totalLoadedBytes += bufBytes.byteLength;
    } else if (typeof item.content === "string") {
      totalLoadedBytes += item.content.length;
    }
    if (totalLoadedBytes > UNPACK_LIMITS.MAX_INFLATED_BYTES) {
      throw new Error("Folder text payload exceeds 300 MB RAM safety limit.");
    }

    const isWasmExt = WASM_EXT_RE.test(path);
    const hasNulls = !item.isBinary && bufBytes !== null && hasBinaryNullBytes(bufBytes);
    const detectedBinary = Boolean(item.isBinary || isWasmExt || hasNulls);

    if (detectedBinary) {
      const magicHex =
        typeof item.magicHex === "string" && item.magicHex.length > 0
          ? item.magicHex
          : bufBytes
            ? bytesToHexSpaced(bufBytes, 16)
            : "";
      const isWasmMagic = magicHex.startsWith("00 61 73 6D");
      const isWasm = Boolean(item.isWasm || isWasmExt || isWasmMagic);
      const actualBytes = declaredBytes || (bufBytes ? bufBytes.byteLength : 0);
      const hasFullBuffer =
        bufBytes !== null && (actualBytes === 0 || bufBytes.byteLength >= actualBytes);

      let wasmMeta = null;
      let entrySha256 = null;

      if (hasFullBuffer && bufBytes) {
        if (isWasm && bufBytes.byteLength <= UNPACK_LIMITS.MAX_WASM_PARSE_BYTES) {
          wasmMeta = parseWasmBinary(bufBytes);
        }

        if (
          (isWasm && bufBytes.byteLength <= UNPACK_LIMITS.MAX_WASM_PARSE_BYTES) ||
          bufBytes.byteLength <= UNPACK_LIMITS.MAX_BINARY_MAGIC_BYTES
        ) {
          entrySha256 = await sha256Hex(bufBytes);
        }

        const rasterMime = getRasterMimeType(path);
        if (
          rasterMime &&
          bufBytes.byteLength <= UNPACK_LIMITS.MAX_RASTER_PREVIEW_BYTES &&
          cumulativeRasterPreviewBytes + bufBytes.byteLength <=
            UNPACK_LIMITS.MAX_RASTER_PREVIEW_TOTAL_BYTES
        ) {
          rawBinaryPreviewMap.set(path, {
            bytes: bufBytes,
            mime: rasterMime,
          });
          cumulativeRasterPreviewBytes += bufBytes.byteLength;
        }
      }

      rawEntries.push({
        path,
        isBinary: true,
        isWasm,
        bytes: actualBytes,
        compressedBytes: actualBytes,
        magicHex,
        wasmMeta,
        sha256: entrySha256,
        content: null,
        skippedReason: item.skippedReason ?? null,
      });
    } else {
      let content = "";
      if (item.skippedReason === "exceeds_single_text_limit") {
        content = null;
      } else if (typeof item.content === "string") {
        content = stripBom(item.content);
      } else if (bufBytes) {
        content = stripBom(decoder.decode(bufBytes));
      }

      rawEntries.push({
        path,
        isBinary: false,
        isWasm: false,
        bytes: declaredBytes || (bufBytes ? bufBytes.byteLength : (content ?? "").length),
        compressedBytes:
          declaredBytes || (bufBytes ? bufBytes.byteLength : (content ?? "").length),
        magicHex: "",
        wasmMeta: null,
        sha256: null,
        content,
        skippedReason: item.skippedReason ?? null,
      });
    }
  }

  const { entries, strippedWrapperDir } = stripCommonWrapperDir(rawEntries);
  const binaryPreviewMap = remapPreviewMapForWrapperDir(
    rawBinaryPreviewMap,
    strippedWrapperDir
  );
  entries.sort((a, b) => a.path.localeCompare(b.path));

  // Deterministic folder fingerprint over sorted paths, sizes, and magic/prefix samples
  const fingerprintParts = entries.map((e) => {
    const sample = e.isBinary ? e.magicHex : (e.content ?? "").slice(0, 64);
    return `${e.path}|${e.bytes}|${sample}`;
  });
  const fingerprintBytes = new TextEncoder().encode(fingerprintParts.join("\n"));
  const sha256 = await sha256Hex(fingerprintBytes);

  return {
    format: "FOLDER",
    sha256,
    extensionId: null,
    extensionIdSource: null,
    packageBytes: totalBytes,
    strippedWrapperDir,
    entries,
    binaryPreviewMap,
  };
}