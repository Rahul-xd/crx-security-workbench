/**
 * Pure-JS, zero-dependency WebAssembly binary metadata parser.
 * Extracts version, imports (section 2), exports (section 7), and section counts
 * directly from raw bytes without ever calling WebAssembly.compile or instantiate.
 */

export const WASM_PARSE_LIMITS = {
  MAX_BYTES: 4 * 1024 * 1024, // 4 MB max WASM binary size
  MAX_IMPORTS: 250,
  MAX_EXPORTS: 250,
  MAX_SECTIONS: 64,
};

const KIND_NAMES = new Map([
  [0x00, "func"],
  [0x01, "table"],
  [0x02, "memory"],
  [0x03, "global"],
  [0x04, "tag"],
]);

const SECTION_NAMES = new Map([
  [0, "custom"],
  [1, "type"],
  [2, "import"],
  [3, "function"],
  [4, "table"],
  [5, "memory"],
  [6, "global"],
  [7, "export"],
  [8, "start"],
  [9, "element"],
  [10, "code"],
  [11, "data"],
  [12, "dataCount"],
]);

const sharedUtf8Decoder =
  typeof TextDecoder === "function"
    ? new TextDecoder("utf-8", { fatal: false })
    : null;

function decodeUtf8Bytes(bytes) {
  if (sharedUtf8Decoder) {
    return sharedUtf8Decoder.decode(bytes);
  }

  // Pure-JS UTF-8 fallback when TextDecoder is unavailable
  let out = "";
  let i = 0;
  const len = bytes.byteLength;
  while (i < len) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0 && i < len) {
      const b1 = bytes[i++] & 0x3f;
      out += String.fromCharCode(((b0 & 0x1f) << 6) | b1);
    } else if ((b0 & 0xf0) === 0xe0 && i + 1 < len) {
      const b1 = bytes[i++] & 0x3f;
      const b2 = bytes[i++] & 0x3f;
      out += String.fromCharCode(((b0 & 0x0f) << 12) | (b1 << 6) | b2);
    } else if ((b0 & 0xf8) === 0xf0 && i + 2 < len) {
      const b1 = bytes[i++] & 0x3f;
      const b2 = bytes[i++] & 0x3f;
      const b3 = bytes[i++] & 0x3f;
      const cp = ((b0 & 0x07) << 18) | (b1 << 6) | (b2 << 6) | b3;
      if (cp >= 0x10000 && cp <= 0x10ffff) {
        const adj = cp - 0x10000;
        out += String.fromCharCode(0xd800 + (adj >> 10), 0xdc00 + (adj & 0x3ff));
      } else {
        out += "\uFFFD";
      }
    } else {
      out += "\uFFFD";
    }
  }
  return out;
}

/**
 * Bounds-checked unsigned 32-bit LEB128 reader (max 5 bytes).
 * Returns `{ value, nextOffset }` or `null` if truncated or overflowing u32.
 */
function readU32Leb128(u8, start, limit) {
  let pos = start;
  let result = 0;
  let shift = 0;

  for (let i = 0; i < 5; i++) {
    if (pos >= limit) return null;
    const byte = u8[pos++];
    // 5th byte may only carry 4 payload bits for u32
    if (i === 4 && (byte & 0xf0) !== 0) return null;
    result = (result | ((byte & 0x7f) << shift)) >>> 0;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7;
  }

  return null;
}

/**
 * Skips an unsigned 64-bit LEB128 (max 10 bytes, used by memory64 limits).
 */
function skipU64Leb128(u8, start, limit) {
  let pos = start;
  for (let i = 0; i < 10; i++) {
    if (pos >= limit) return null;
    const byte = u8[pos++];
    if ((byte & 0x80) === 0) {
      return pos;
    }
  }
  return null;
}

/**
 * Skips a signed 33-bit LEB128 (max 5 bytes, used by GC heaptype indices).
 */
function skipS33Leb128(u8, start, limit) {
  let pos = start;
  for (let i = 0; i < 5; i++) {
    if (pos >= limit) return null;
    const byte = u8[pos++];
    if ((byte & 0x80) === 0) {
      return pos;
    }
  }
  return null;
}

/**
 * Reads a length-prefixed UTF-8 WASM name (`vec(byte)`).
 */
function readName(u8, start, limit) {
  const lenRes = readU32Leb128(u8, start, limit);
  if (!lenRes) return null;
  const end = lenRes.nextOffset + lenRes.value;
  if (end < lenRes.nextOffset || end > limit) return null;
  const value = decodeUtf8Bytes(u8.subarray(lenRes.nextOffset, end));
  return { value, nextOffset: end };
}

/**
 * Skips a WASM value/reference type payload (MVP + reference-types + GC ref types).
 */
function skipValOrRefType(u8, start, limit) {
  if (start >= limit) return null;
  const code = u8[start];
  const next = start + 1;
  // GC typed reference: (ref null ht) = 0x63, (ref ht) = 0x64
  if (code === 0x63 || code === 0x64) {
    return skipS33Leb128(u8, next, limit);
  }
  return next;
}

/**
 * Skips a WASM limits descriptor (supports MVP, shared threads bit 0x02, memory64 bit 0x04).
 */
function skipLimits(u8, start, limit) {
  if (start >= limit) return null;
  const flags = u8[start];
  if ((flags & ~0x07) !== 0) return null;

  const hasMax = (flags & 0x01) !== 0;
  const isMemory64 = (flags & 0x04) !== 0;
  let pos = start + 1;

  if (isMemory64) {
    pos = skipU64Leb128(u8, pos, limit);
    if (pos === null) return null;
    if (hasMax) {
      pos = skipU64Leb128(u8, pos, limit);
      if (pos === null) return null;
    }
  } else {
    const minRes = readU32Leb128(u8, pos, limit);
    if (!minRes) return null;
    pos = minRes.nextOffset;
    if (hasMax) {
      const maxRes = readU32Leb128(u8, pos, limit);
      if (!maxRes) return null;
      pos = maxRes.nextOffset;
    }
  }

  return pos;
}

function makeFailure(reason) {
  return {
    ok: false,
    reason,
    version: null,
    imports: [],
    exports: [],
    importCount: 0,
    exportCount: 0,
    sectionCounts: {},
    truncated: false,
  };
}

function parseImportSection(u8, start, end, imports) {
  const countRes = readU32Leb128(u8, start, end);
  if (!countRes) {
    return { parsedCount: 0, declaredCount: 0, truncated: true };
  }

  const declaredCount = countRes.value;
  let pos = countRes.nextOffset;
  let parsedCount = 0;
  let truncated = false;

  for (let i = 0; i < declaredCount; i++) {
    if (imports.length >= WASM_PARSE_LIMITS.MAX_IMPORTS) {
      truncated = true;
      break;
    }
    if (pos >= end) {
      truncated = true;
      break;
    }

    const modRes = readName(u8, pos, end);
    if (!modRes) {
      truncated = true;
      break;
    }
    pos = modRes.nextOffset;

    const nameRes = readName(u8, pos, end);
    if (!nameRes) {
      truncated = true;
      break;
    }
    pos = nameRes.nextOffset;

    if (pos >= end) {
      truncated = true;
      break;
    }
    const kindByte = u8[pos++];
    const kind = KIND_NAMES.get(kindByte);
    if (!kind) {
      truncated = true;
      break;
    }

    // Skip import descriptor type payload per WebAssembly binary spec
    if (kindByte === 0x00) {
      // func: typeidx
      const typeRes = readU32Leb128(u8, pos, end);
      if (!typeRes) {
        truncated = true;
        break;
      }
      pos = typeRes.nextOffset;
    } else if (kindByte === 0x01) {
      // table: reftype + limits
      pos = skipValOrRefType(u8, pos, end);
      if (pos === null) {
        truncated = true;
        break;
      }
      pos = skipLimits(u8, pos, end);
      if (pos === null) {
        truncated = true;
        break;
      }
    } else if (kindByte === 0x02) {
      // memory: limits
      pos = skipLimits(u8, pos, end);
      if (pos === null) {
        truncated = true;
        break;
      }
    } else if (kindByte === 0x03) {
      // global: valtype + mutability byte (0x00 | 0x01)
      pos = skipValOrRefType(u8, pos, end);
      if (pos === null || pos >= end) {
        truncated = true;
        break;
      }
      const mut = u8[pos++];
      if (mut !== 0x00 && mut !== 0x01) {
        truncated = true;
        break;
      }
    } else if (kindByte === 0x04) {
      // tag (exception handling): attribute byte (0x00) + typeidx
      if (pos >= end) {
        truncated = true;
        break;
      }
      pos += 1; // attribute byte
      const typeRes = readU32Leb128(u8, pos, end);
      if (!typeRes) {
        truncated = true;
        break;
      }
      pos = typeRes.nextOffset;
    }

    imports.push({
      module: modRes.value,
      name: nameRes.value,
      kind,
    });
    parsedCount += 1;
  }

  // Cap reported count to physically plausible entries if stopped at MAX_IMPORTS
  const maxPossibleInSection = Math.floor((end - countRes.nextOffset) / 4);
  const reportedCount =
    truncated && imports.length >= WASM_PARSE_LIMITS.MAX_IMPORTS && declaredCount <= maxPossibleInSection
      ? declaredCount
      : parsedCount;

  return { parsedCount, declaredCount: reportedCount, truncated };
}

function parseExportSection(u8, start, end, exportsList) {
  const countRes = readU32Leb128(u8, start, end);
  if (!countRes) {
    return { parsedCount: 0, declaredCount: 0, truncated: true };
  }

  const declaredCount = countRes.value;
  let pos = countRes.nextOffset;
  let parsedCount = 0;
  let truncated = false;

  for (let i = 0; i < declaredCount; i++) {
    if (exportsList.length >= WASM_PARSE_LIMITS.MAX_EXPORTS) {
      truncated = true;
      break;
    }
    if (pos >= end) {
      truncated = true;
      break;
    }

    const nameRes = readName(u8, pos, end);
    if (!nameRes) {
      truncated = true;
      break;
    }
    pos = nameRes.nextOffset;

    if (pos >= end) {
      truncated = true;
      break;
    }
    const kindByte = u8[pos++];
    const kind = KIND_NAMES.get(kindByte);
    if (!kind) {
      truncated = true;
      break;
    }

    const idxRes = readU32Leb128(u8, pos, end);
    if (!idxRes) {
      truncated = true;
      break;
    }
    pos = idxRes.nextOffset;

    exportsList.push({
      name: nameRes.value,
      kind,
      index: idxRes.value,
    });
    parsedCount += 1;
  }

  const maxPossibleInSection = Math.floor((end - countRes.nextOffset) / 3);
  const reportedCount =
    truncated && exportsList.length >= WASM_PARSE_LIMITS.MAX_EXPORTS && declaredCount <= maxPossibleInSection
      ? declaredCount
      : parsedCount;

  return { parsedCount, declaredCount: reportedCount, truncated };
}

/**
 * Parses a WebAssembly binary buffer into a small, clone-safe JSON summary.
 */
export function parseWasmBinary(u8) {
  const bytes =
    u8 instanceof Uint8Array
      ? u8
      : u8 instanceof ArrayBuffer
        ? new Uint8Array(u8)
        : null;

  if (!bytes || bytes.byteLength < 8) {
    return makeFailure("invalid_magic");
  }
  if (bytes.byteLength > WASM_PARSE_LIMITS.MAX_BYTES) {
    return makeFailure("exceeds_size_limit");
  }

  // Validate magic "\0asm" (0x00 0x61 0x73 0x6D)
  if (
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d
  ) {
    return makeFailure("invalid_magic");
  }

  // Validate 4-byte little-endian version === 1
  const version =
    (bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24)) >>> 0;
  if (version !== 1) {
    return makeFailure("invalid_magic");
  }

  const imports = [];
  const exportsList = [];
  const sectionCounts = {};
  let importCount = 0;
  let exportCount = 0;
  let truncated = false;

  let offset = 8;
  let sectionsSeen = 0;
  const totalLen = bytes.byteLength;

  while (offset < totalLen) {
    if (sectionsSeen >= WASM_PARSE_LIMITS.MAX_SECTIONS) {
      truncated = true;
      break;
    }

    const sectionId = bytes[offset++];
    const sizeRes = readU32Leb128(bytes, offset, totalLen);
    if (!sizeRes) {
      truncated = true;
      break;
    }

    const sectionStart = sizeRes.nextOffset;
    const sectionEnd = sectionStart + sizeRes.value;
    if (sectionEnd < sectionStart || sectionEnd > totalLen) {
      truncated = true;
      break;
    }

    const sectionKey = SECTION_NAMES.get(sectionId) ?? `section_${sectionId}`;
    sectionCounts[sectionKey] = (sectionCounts[sectionKey] ?? 0) + 1;
    sectionsSeen += 1;

    if (sectionId === 2) {
      const imp = parseImportSection(bytes, sectionStart, sectionEnd, imports);
      importCount += imp.declaredCount;
      if (imp.truncated) truncated = true;
    } else if (sectionId === 7) {
      const exp = parseExportSection(bytes, sectionStart, sectionEnd, exportsList);
      exportCount += exp.declaredCount;
      if (exp.truncated) truncated = true;
    }

    // O(1) advance past every section using its declared byte length
    offset = sectionEnd;
  }

  return {
    ok: true,
    version,
    imports,
    exports: exportsList,
    importCount,
    exportCount,
    sectionCounts,
    truncated,
  };
}