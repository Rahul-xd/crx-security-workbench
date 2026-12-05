import { unzipSync } from "fflate";

export const UNPACK_LIMITS = {
  MAX_HEADER_BYTES: 10 * 1024 * 1024,       // 10 MB CRX header cap
  MAX_TOTAL_UNZIPPED: 80 * 1024 * 1024,     // 80 MB total decompressed ceiling
  MAX_SINGLE_TEXT_BYTES: 5 * 1024 * 1024,   // 5 MB per text file
  MAX_SINGLE_BINARY_MAGIC_BYTES: 10 * 1024 * 1024, // 10 MB max binary inflate for magic bytes
  MAX_ENTRIES: 10000,
};

const TEXT_EXT_RE = /\.(js|mjs|cjs|json|html|htm|css|ts|jsx|tsx|xml|txt|md|svg|map)$/i;
const WASM_EXT_RE = /\.wasm$/i;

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

function rotr(value, bits) {
  return (value >>> bits) | (value << (32 - bits));
}

function pureJsSha256Hex(bytes) {
  const len = bytes.byteLength;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[len] = 0x80;

  const view = new DataView(padded.buffer);
  const totalBits = len * 8;
  const highBits = Math.floor(totalBits / 0x100000000);
  const lowBits = totalBits >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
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
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, "0"))
    .join("");
}

/**
 * Computes lowercase SHA-256 hex using Web Crypto when available,
 * falling back to pure-JS SHA-256 on opaque file:// origins.
 */
export async function sha256Hex(bufferOrBytes) {
  const bytes =
    bufferOrBytes instanceof Uint8Array
      ? bufferOrBytes
      : new Uint8Array(bufferOrBytes);

  if (globalThis.crypto && globalThis.crypto.subtle && typeof globalThis.crypto.subtle.digest === "function") {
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

function cleanEntryPath(rawPath) {
  return String(rawPath || "").replace(/^\.?\//, "").replace(/\\/g, "/");
}

function findZipOffset(buf) {
  if (buf.byteLength < 16) {
    throw new Error("File is too small to be a valid CRX or ZIP archive.");
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  // Standard ZIP archive starts with PK\x03\x04
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    return { offset: 0, format: "ZIP" };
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
    return { offset, format: "CRX3" };
  }

  if (version === 2) {
    const pubKeyLen = view.getUint32(8, true);
    const sigLen = view.getUint32(12, true);
    const offset = 16 + pubKeyLen + sigLen;
    if (pubKeyLen + sigLen > UNPACK_LIMITS.MAX_HEADER_BYTES || offset >= buf.byteLength) {
      throw new Error("Invalid CRX2 header lengths.");
    }
    return { offset, format: "CRX2" };
  }

  throw new Error(`Unsupported CRX version: ${version}`);
}

/**
 * Unpacks a CRX3, CRX2, or ZIP archive with ZIP-bomb guards and full binary/WASM inventory.
 * Binary assets are never UTF-8 decoded; only their metadata and first 16 magic bytes are retained.
 */
export async function unpackCrx(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const sha256 = await sha256Hex(bytes);
  const { offset, format } = findZipOffset(bytes);
  const zipSlice = bytes.subarray(offset);

  const inventoryMap = new Map();
  let entryCount = 0;
  let declaredTotalBytes = 0;
  let plannedInflateBytes = 0;

  const unzipped = unzipSync(zipSlice, {
    filter(file) {
      if (file.name.endsWith("/")) return false;

      entryCount += 1;
      if (entryCount > UNPACK_LIMITS.MAX_ENTRIES) {
        throw new Error(`Archive exceeds maximum entry limit (${UNPACK_LIMITS.MAX_ENTRIES}).`);
      }

      const path = cleanEntryPath(file.name);
      if (!path) return false;

      const origSize = Number(file.originalSize) || 0;
      const compSize = Number(file.size) || 0;
      declaredTotalBytes += origSize;

      if (declaredTotalBytes > UNPACK_LIMITS.MAX_TOTAL_UNZIPPED) {
        throw new Error("Archive exceeds 80 MB total decompression safety limit (possible ZIP bomb).");
      }

      const isWasm = WASM_EXT_RE.test(path);
      const isTextCandidate = !isWasm && TEXT_EXT_RE.test(path);

      if (isTextCandidate) {
        if (origSize > UNPACK_LIMITS.MAX_SINGLE_TEXT_BYTES) {
          inventoryMap.set(path, {
            rawName: file.name,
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
        plannedInflateBytes += origSize;
        if (plannedInflateBytes > UNPACK_LIMITS.MAX_TOTAL_UNZIPPED) {
          throw new Error("Archive exceeds safety decompression limit (possible ZIP bomb).");
        }
        inventoryMap.set(path, {
          rawName: file.name,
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

      // Binary or WASM asset: inflate only if within magic-byte cap, never UTF-8 decode
      const canInflateForMagic =
        origSize <= UNPACK_LIMITS.MAX_SINGLE_BINARY_MAGIC_BYTES &&
        plannedInflateBytes + origSize <= UNPACK_LIMITS.MAX_TOTAL_UNZIPPED;

      if (canInflateForMagic) {
        plannedInflateBytes += origSize;
      }

      inventoryMap.set(path, {
        rawName: file.name,
        path,
        isBinary: true,
        isWasm,
        bytes: origSize,
        compressedBytes: compSize,
        skippedReason: canInflateForMagic ? null : "binary_magic_skipped_size",
        willInflate: canInflateForMagic,
      });
      return canInflateForMagic;
    },
  });

  // Verify actual decompressed byte sum in case a hostile ZIP lied about originalSize
  let actualTotalInflated = 0;
  for (const data of Object.values(unzipped)) {
    actualTotalInflated += data.byteLength;
    if (actualTotalInflated > UNPACK_LIMITS.MAX_TOTAL_UNZIPPED) {
      throw new Error("Decompressed archive payload exceeded 80 MB safety limit (possible ZIP bomb).");
    }
  }

  const decoder = new TextDecoder("utf-8", { fatal: false });
  const entries = [];

  for (const meta of inventoryMap.values()) {
    const rawData = unzipped[meta.rawName] || null;
    const actualBytes = rawData ? rawData.byteLength : meta.bytes;

    // Detect NUL bytes in files with text extensions (e.g., misnamed binary blobs)
    const detectedBinary =
      meta.isBinary || (rawData !== null && hasBinaryNullBytes(rawData));

    if (detectedBinary) {
      const magicHex = rawData ? bytesToHexSpaced(rawData, 16) : "";
      const isWasmMagic = magicHex.startsWith("00 61 73 6D");
      entries.push({
        path: meta.path,
        isBinary: true,
        isWasm: meta.isWasm || isWasmMagic,
        bytes: actualBytes,
        compressedBytes: meta.compressedBytes,
        magicHex,
        content: null,
        skippedReason: meta.skippedReason,
      });
    } else {
      entries.push({
        path: meta.path,
        isBinary: false,
        isWasm: false,
        bytes: actualBytes,
        compressedBytes: meta.compressedBytes,
        magicHex: "",
        content: rawData ? decoder.decode(rawData) : "",
        skippedReason: meta.skippedReason,
      });
    }
  }

  entries.sort((a, b) => a.path.localeCompare(b.path));

  return {
    format,
    sha256,
    packageBytes: bytes.byteLength,
    entries,
  };
}