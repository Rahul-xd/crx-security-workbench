import * as acorn from "acorn";
import { generate as astringGenerate } from "astring";
import { stripBom } from "./crxUnpacker.js";

const VALID_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const ESCAPED_STRING_RAW_RE = /\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\}/;
const BASE64_STRICT_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_FOLDED_STRING_LEN = 32768;
const MAX_ATOB_INPUT_LEN = 16384;
const MAX_CHARCODE_ARGS = 4096;
const MAX_TRANSFORM_DEPTH = 500;

const HTML_VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

/**
 * Heuristic check for minified or single-line bundled JavaScript.
 */
export function isMinifiedJs(code) {
  if (!code || code.length < 180) return false;

  const lines = code.split("\n");
  const lineCount = lines.length;
  const avgLineLen = code.length / Math.max(lineCount, 1);

  if (avgLineLen > 140) return true;
  if (lineCount <= 5 && code.length > 500) return true;

  let maxLineLen = 0;
  let longLineChars = 0;
  for (let i = 0; i < lineCount; i++) {
    const len = lines[i].length;
    if (len > maxLineLen) maxLineLen = len;
    if (len > 400) longLineChars += len;
  }

  return maxLineLen > 1200 && longLineChars / code.length > 0.4;
}

/**
 * Checks if any single line exceeds a safety threshold (used for wrap/format hints).
 */
export function hasUltraLongLine(code, threshold = 4000) {
  if (!code || code.length <= threshold) return false;
  let start = 0;
  while (start < code.length) {
    const nl = code.indexOf("\n", start);
    const end = nl === -1 ? code.length : nl;
    if (end - start > threshold) return true;
    if (nl === -1) break;
    start = nl + 1;
  }
  return false;
}

function isCleanPrintableText(str) {
  if (typeof str !== "string" || str.length === 0) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 0) return false; // Never decode NUL-bearing binary blobs into JS source
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126) || c >= 160) {
      printable += 1;
    }
  }
  return printable / str.length >= 0.9;
}

function safeDecodeAtob(input) {
  if (typeof input !== "string" || input.length < 4 || input.length > MAX_ATOB_INPUT_LEN) {
    return null;
  }
  const compact = input.replace(/\s+/g, "");
  if (compact.length % 4 === 1 || !BASE64_STRICT_RE.test(compact)) {
    return null;
  }
  if (typeof globalThis.atob !== "function") return null;

  try {
    const decoded = globalThis.atob(compact);
    return isCleanPrintableText(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

function resolveStaticCallee(node) {
  if (!node) return null;
  if (node.type === "Identifier") return node.name;
  if (node.type === "MemberExpression" && !node.computed && node.property?.type === "Identifier") {
    const obj = resolveStaticCallee(node.object);
    return obj ? `${obj}.${node.property.name}` : null;
  }
  return null;
}

/**
 * Recursive bottom-up ESTree transformer (children transformed before parent).
 * Guarded by MAX_TRANSFORM_DEPTH so pathological obfuscation never overflows the call stack.
 */
function transformAst(node, visitors, depth = 0) {
  if (!node || typeof node !== "object" || depth > MAX_TRANSFORM_DEPTH) {
    return node;
  }

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      const child = node[i];
      if (child && typeof child === "object") {
        node[i] = transformAst(child, visitors, depth + 1);
      }
    }
    return node;
  }

  const keys = Object.keys(node);
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    if (key === "type" || key === "start" || key === "end" || key === "loc" || key === "range") {
      continue;
    }
    const child = node[key];
    if (child && typeof child === "object") {
      node[key] = transformAst(child, visitors, depth + 1);
    }
  }

  const visitor = typeof node.type === "string" ? visitors[node.type] : null;
  return typeof visitor === "function" ? visitor(node) : node;
}

/**
 * Tier 1A Normalize-First Engine:
 * - Strict acorn.parse() ONLY (never passes acorn-loose ASTs into astring).
 * - Runs safe, side-effect-free static deobfuscation passes bottom-up.
 * - Emits clean formatted JavaScript via astring inside try/catch.
 */
export function normalizeJavaScriptTier1A(rawCode) {
  const code = stripBom(String(rawCode ?? ""));
  const stats = {
    foldedConcats: 0,
    decodedEscapes: 0,
    decodedAtob: 0,
    decodedCharCode: 0,
    unwrappedProps: 0,
  };

  const baseOpts = {
    ecmaVersion: "latest",
    locations: false,
    ranges: false,
    allowHashBang: true,
    allowAwaitOutsideFunction: true,
  };

  let ast = null;
  try {
    ast = acorn.parse(code, { ...baseOpts, sourceType: "module" });
  } catch {
    try {
      ast = acorn.parse(code, { ...baseOpts, sourceType: "script" });
    } catch (parseErr) {
      return {
        ok: false,
        content: null,
        mode: "none",
        stats,
        error: parseErr instanceof Error ? parseErr.message : String(parseErr),
      };
    }
  }

  try {
    const transformed = transformAst(ast, {
      Literal(node) {
        if (
          typeof node.value === "string" &&
          typeof node.raw === "string" &&
          ESCAPED_STRING_RAW_RE.test(node.raw)
        ) {
          stats.decodedEscapes += 1;
          return {
            type: "Literal",
            value: node.value,
          };
        }
        return node;
      },

      BinaryExpression(node) {
        if (
          node.operator === "+" &&
          node.left?.type === "Literal" &&
          node.right?.type === "Literal" &&
          typeof node.left.value === "string" &&
          typeof node.right.value === "string" &&
          node.left.value.length + node.right.value.length <= MAX_FOLDED_STRING_LEN
        ) {
          stats.foldedConcats += 1;
          return {
            type: "Literal",
            value: node.left.value + node.right.value,
          };
        }
        return node;
      },

      CallExpression(node) {
        const calleeName = resolveStaticCallee(node.callee);
        if (!calleeName) return node;

        if (
          (calleeName === "atob" ||
            calleeName === "window.atob" ||
            calleeName === "self.atob" ||
            calleeName === "globalThis.atob") &&
          node.arguments?.length === 1 &&
          node.arguments[0]?.type === "Literal" &&
          typeof node.arguments[0].value === "string"
        ) {
          const decoded = safeDecodeAtob(node.arguments[0].value);
          if (decoded !== null) {
            stats.decodedAtob += 1;
            return {
              type: "Literal",
              value: decoded,
            };
          }
        }

        if (
          (calleeName === "String.fromCharCode" ||
            calleeName === "window.String.fromCharCode" ||
            calleeName === "globalThis.String.fromCharCode") &&
          node.arguments?.length >= 1 &&
          node.arguments.length <= MAX_CHARCODE_ARGS
        ) {
          const codes = [];
          let allValidNums = true;
          for (let i = 0; i < node.arguments.length; i++) {
            const arg = node.arguments[i];
            if (
              arg?.type === "Literal" &&
              typeof arg.value === "number" &&
              Number.isInteger(arg.value) &&
              arg.value >= 1 &&
              arg.value <= 0xffff
            ) {
              codes.push(arg.value);
            } else {
              allValidNums = false;
              break;
            }
          }

          if (allValidNums) {
            const decoded = String.fromCharCode(...codes);
            if (isCleanPrintableText(decoded)) {
              stats.decodedCharCode += 1;
              return {
                type: "Literal",
                value: decoded,
              };
            }
          }
        }

        return node;
      },

      MemberExpression(node) {
        if (
          node.computed === true &&
          node.property?.type === "Literal" &&
          typeof node.property.value === "string" &&
          VALID_IDENT_RE.test(node.property.value) &&
          !(node.object?.type === "Literal" && typeof node.object.value === "number")
        ) {
          stats.unwrappedProps += 1;
          return {
            type: "MemberExpression",
            object: node.object,
            property: {
              type: "Identifier",
              name: node.property.value,
            },
            computed: false,
            optional: Boolean(node.optional),
          };
        }
        return node;
      },
    });

    const generated = astringGenerate(transformed, {
      indent: "  ",
      lineEnd: "\n",
    });

    // Release AST references immediately
    ast = null;

    return {
      ok: true,
      content: generated.trimEnd() + "\n",
      mode: "ast-astring",
      stats,
      error: null,
    };
  } catch (genErr) {
    ast = null;
    return {
      ok: false,
      content: null,
      mode: "none",
      stats,
      error: genErr instanceof Error ? genErr.message : String(genErr),
    };
  }
}

/**
 * O(N) lexer-aware JavaScript formatter used for Tier 1B (350 KB – 1.2 MB),
 * acorn-loose fallback, and fast on-demand Tier 2/3 formatting.
 * Preserves comments, strings, nested template literals, and regex literals.
 */
export function lightFormatJs(rawSrc) {
  const src = stripBom(String(rawSrc ?? "")).replace(/\r\n?/g, "\n");
  const out = [];
  const tplStack = [];
  let i = 0;
  const n = src.length;
  let indent = 0;
  let paren = 0;
  let lastSig = "";

  const pad = () => "  ".repeat(Math.min(24, Math.max(0, indent)));
  const isIdStart = (c) => Boolean(c) && /[A-Za-z_$]/.test(c);
  const isIdPart = (c) => Boolean(c) && /[A-Za-z0-9_$]/.test(c);
  const reAfter =
    /^(?:[({[,;:=!?&|^~+\-*%<>]|return|case|in|of|typeof|void|delete|throw|new|yield|await|else|do|)$/;

  const trimTail = () => {
    while (out.length > 0) {
      const t = out[out.length - 1].replace(/[ \t]+$/, "");
      if (!t) {
        out.pop();
      } else {
        out[out.length - 1] = t;
        break;
      }
    }
  };

  const endsNL = () => out.length > 0 && out[out.length - 1].endsWith("\n");

  const scanTemplateChunk = (startIdx) => {
    let j = startIdx;
    while (j < n) {
      if (src[j] === "\\") {
        j += 2;
        continue;
      }
      if (src[j] === "$" && src[j + 1] === "{") {
        j += 2;
        tplStack.push(0);
        lastSig = "{";
        break;
      }
      if (src[j] === "`") {
        j += 1;
        lastSig = "str";
        break;
      }
      j += 1;
    }
    const end = Math.min(n, j);
    out.push(src.slice(startIdx - 1, end));
    return end;
  };

  while (i < n) {
    const c = src[i];
    const nx = src[i + 1];

    // Single-line comment
    if (c === "/" && nx === "/") {
      const nl = src.indexOf("\n", i);
      const e = nl < 0 ? n : nl + 1;
      out.push(src.slice(i, e));
      i = e;
      continue;
    }

    // Block comment
    if (c === "/" && nx === "*") {
      const close = src.indexOf("*/", i + 2);
      const e = close < 0 ? n : close + 2;
      out.push(src.slice(i, e));
      i = e;
      continue;
    }

    // Single / Double quoted string
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n) {
        if (src[j] === "\\") {
          j += 2;
          continue;
        }
        if (src[j] === c) {
          j += 1;
          break;
        }
        if (src[j] === "\n") {
          break;
        }
        j += 1;
      }
      const end = Math.min(n, j);
      out.push(src.slice(i, end));
      i = end;
      lastSig = "str";
      continue;
    }

    // Template literal start
    if (c === "`") {
      i = scanTemplateChunk(i + 1);
      continue;
    }

    // Brace tracking inside template literal ${ ... }
    if (c === "}" && tplStack.length > 0) {
      if (tplStack[tplStack.length - 1] === 0) {
        tplStack.pop();
        i = scanTemplateChunk(i + 1);
        continue;
      }
      tplStack[tplStack.length - 1] -= 1;
    } else if (c === "{" && tplStack.length > 0) {
      tplStack[tplStack.length - 1] += 1;
    }

    // Increment / decrement operators (prevent regex misdetection)
    if ((c === "+" && nx === "+") || (c === "-" && nx === "-")) {
      out.push(c + nx);
      i += 2;
      lastSig = "++";
      continue;
    }

    // Regex literal
    if (c === "/" && reAfter.test(lastSig)) {
      let j = i + 1;
      let inCls = false;
      while (j < n && src[j] !== "\n") {
        if (src[j] === "\\") {
          j += 2;
          continue;
        }
        if (src[j] === "[") {
          inCls = true;
        } else if (src[j] === "]") {
          inCls = false;
        } else if (src[j] === "/" && !inCls) {
          j += 1;
          while (j < n && /[a-z]/i.test(src[j])) j += 1;
          break;
        }
        j += 1;
      }
      const end = Math.min(n, j);
      out.push(src.slice(i, end));
      i = end;
      lastSig = "re";
      continue;
    }

    // Identifier or keyword
    if (isIdStart(c)) {
      let j = i + 1;
      while (j < n && isIdPart(src[j])) j += 1;
      const word = src.slice(i, j);
      out.push(word);
      i = j;
      lastSig = word;
      continue;
    }

    if (c === "(") {
      paren += 1;
      out.push(c);
      lastSig = c;
      i += 1;
      continue;
    }

    if (c === ")") {
      paren = Math.max(0, paren - 1);
      out.push(c);
      lastSig = c;
      i += 1;
      continue;
    }

    if (c === "{" && tplStack.length === 0) {
      indent += 1;
      out.push("{\n" + pad());
      lastSig = c;
      i += 1;
      while (i < n && (src[i] === " " || src[i] === "\t")) i += 1;
      continue;
    }

    if (c === "}" && tplStack.length === 0) {
      indent = Math.max(0, indent - 1);
      trimTail();
      out.push((endsNL() ? "" : "\n") + pad() + "}");
      lastSig = c;
      i += 1;
      if (i < n && !/[;,)\n}\].:]/.test(src[i])) {
        out.push("\n" + pad());
      }
      continue;
    }

    if (c === ";" && paren === 0 && tplStack.length === 0) {
      out.push(";\n" + pad());
      lastSig = c;
      i += 1;
      while (i < n && (src[i] === " " || src[i] === "\t")) i += 1;
      continue;
    }

    out.push(c);
    if (!/\s/.test(c)) lastSig = c;
    i += 1;
  }

  return out.join("").replace(/\n{3,}/g, "\n\n").trim() + "\n";
}

/**
 * Formats JSON with 2-space indentation.
 */
export function formatJson(rawCode) {
  const clean = stripBom(String(rawCode ?? ""));
  try {
    const parsed = JSON.parse(clean);
    return {
      ok: true,
      content: JSON.stringify(parsed, null, 2) + "\n",
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      content: clean,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function formatCss(rawCode) {
  const src = stripBom(String(rawCode ?? "")).replace(/\r\n?/g, "\n");
  const out = [];
  let i = 0;
  const n = src.length;
  let indent = 0;
  let parenDepth = 0;

  const pad = () => "  ".repeat(Math.min(16, Math.max(0, indent)));
  const trimRight = () => {
    while (out.length > 0) {
      const trimmed = out[out.length - 1].replace(/[ \t]+$/, "");
      if (!trimmed) out.pop();
      else {
        out[out.length - 1] = trimmed;
        break;
      }
    }
  };

  while (i < n) {
    const c = src[i];
    const nx = src[i + 1];

    if (c === "/" && nx === "*") {
      const end = src.indexOf("*/", i + 2);
      const stop = end < 0 ? n : end + 2;
      out.push(src.slice(i, stop));
      i = stop;
      continue;
    }

    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n) {
        if (src[j] === "\\") {
          j += 2;
          continue;
        }
        if (src[j] === c) {
          j += 1;
          break;
        }
        j += 1;
      }
      const end = Math.min(n, j);
      out.push(src.slice(i, end));
      i = end;
      continue;
    }

    if (c === "(") {
      parenDepth += 1;
      out.push(c);
      i += 1;
      continue;
    }

    if (c === ")") {
      parenDepth = Math.max(0, parenDepth - 1);
      out.push(c);
      i += 1;
      continue;
    }

    if (c === "{" && parenDepth === 0) {
      trimRight();
      indent += 1;
      out.push(" {\n" + pad());
      i += 1;
      while (i < n && /\s/.test(src[i])) i += 1;
      continue;
    }

    if (c === "}" && parenDepth === 0) {
      indent = Math.max(0, indent - 1);
      trimRight();
      out.push("\n" + pad() + "}\n" + (indent === 0 ? "\n" : pad()));
      i += 1;
      while (i < n && /\s/.test(src[i])) i += 1;
      continue;
    }

    if (c === ";" && parenDepth === 0) {
      out.push(";\n" + pad());
      i += 1;
      while (i < n && /\s/.test(src[i])) i += 1;
      continue;
    }

    out.push(c);
    i += 1;
  }

  return out.join("").replace(/\n{3,}/g, "\n\n").trim() + "\n";
}

function formatHtml(rawCode) {
  const src = stripBom(String(rawCode ?? "")).replace(/\r\n?/g, "\n");
  const tokens = src.split(/(<[^>]+>)/g);
  const lines = [];
  let indent = 0;
  let insideRawTag = null;

  const pad = () => "  ".repeat(Math.min(16, Math.max(0, indent)));

  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (!token) continue;

    if (token.startsWith("<") && token.endsWith(">")) {
      const trimmed = token.trim();
      const closeMatch = trimmed.match(/^<\s*\/\s*([A-Za-z][A-Za-z0-9:-]*)/);

      if (closeMatch) {
        const closeName = closeMatch[1].toLowerCase();
        if (insideRawTag === closeName) {
          insideRawTag = null;
        }
        indent = Math.max(0, indent - 1);
        lines.push(`${pad()}${trimmed}`);
        continue;
      }

      if (insideRawTag) {
        lines.push(token);
        continue;
      }

      const isCommentOrDecl = trimmed.startsWith("<!") || trimmed.startsWith("<?");
      const openMatch = trimmed.match(/^<\s*([A-Za-z][A-Za-z0-9:-]*)/);
      const tagName = openMatch ? openMatch[1].toLowerCase() : "";
      const isSelfClosing = trimmed.endsWith("/>") || HTML_VOID_TAGS.has(tagName);

      lines.push(`${pad()}${trimmed}`);

      if (!isCommentOrDecl && !isSelfClosing && tagName) {
        indent += 1;
        if (tagName === "style" || tagName === "pre" || tagName === "textarea" || tagName === "scr" + "ipt") {
          insideRawTag = tagName;
        }
      }
    } else if (insideRawTag) {
      if (token.trim().length > 0) {
        lines.push(token.replace(/^\n+|\n+$/g, ""));
      }
    } else {
      const compact = token.replace(/\s+/g, " ").trim();
      if (compact.length > 0) {
        lines.push(`${pad()}${compact}`);
      }
    }
  }

  return lines.join("\n").replace(/\n{3,}/g, "\n\n").trim() + "\n";
}

/**
 * Lightweight on-demand formatter for HTML and CSS files (zero external dependencies).
 */
export function formatHtmlOrCss(filePath, rawCode) {
  if (/\.css$/i.test(filePath || "")) {
    return {
      ok: true,
      mode: "css-format",
      content: formatCss(rawCode),
      error: null,
    };
  }
  if (/\.html?$/i.test(filePath || "")) {
    return {
      ok: true,
      mode: "html-format",
      content: formatHtml(rawCode),
      error: null,
    };
  }
  return {
    ok: false,
    mode: "none",
    content: String(rawCode ?? ""),
    error: "Unsupported file type for HTML/CSS formatter.",
  };
}