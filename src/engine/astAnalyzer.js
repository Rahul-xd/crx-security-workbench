import * as acorn from "acorn";
import * as acornLoose from "acorn-loose";
import * as acornWalk from "acorn-walk";
import { normalizePath } from "./manifestAuditor.js";

const KEY_PROP_NAMES = new Set([
  "type",
  "action",
  "cmd",
  "command",
  "event",
  "method",
  "op",
  "message",
  "topic",
  "name",
  "kind",
]);

const PRIVILEGED_SINKS = [
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "navigator.sendBeacon",
  "navigator.clipboard",
  "importScripts",
  "eval",
  "Function",
  "document.cookie",
  "$.ajax",
  "$.get",
  "$.post",
  "$.getJSON",
  "$.getScript",
  "jQuery.ajax",
  "jQuery.get",
  "jQuery.post",
  "jQuery.getJSON",
  "jQuery.getScript",
  "chrome.cookies",
  "chrome.scripting",
  "chrome.declarativeNetRequest",
  "chrome.runtime.setUninstallURL",
  "chrome.tabs.executeScript",
  "chrome.tabs.update",
  "chrome.webRequest",
  "chrome.history",
  "chrome.downloads",
  "chrome.debugger",
  "chrome.proxy",
  "chrome.offscreen",
];

const DOM_SINK_PROPS = new Set(["innerHTML", "outerHTML", "insertAdjacentHTML"]);
const EXTENSION_ID_RE = /^[a-p]{32}$/;
const URL_LITERAL_RE = /^(https?|wss?):\/\/[^\s"'<>]{3,}/i;
const URL_EMBEDDED_RE = /(?:https?|wss?):\/\/[^\s"'`<>)}\]]{4,}/gi;
const CSS_URL_RE =
  /url\(\s*["']?((?:https?|wss?):\/\/[^"')]+)["']?\s*\)|@import\s+["']((?:https?|wss?):\/\/[^"']+)["']/gi;

// Known non-window postMessage receivers (MessageChannel ports, Web Workers, BroadcastChannel)
const NON_WINDOW_POSTMESSAGE_RE =
  /(?:^|\.)(?:port[12]?|messagePort|worker|serviceWorker|sharedWorker|broadcastChannel|channel|bc)\.postMessage$/i;

// Explicit Window-like postMessage receivers
const EXPLICIT_WINDOW_POSTMESSAGE_RE =
  /^(?:(?:window|self|globalThis)\.)?(?:(?:top|parent|opener)\.)?postMessage$|^(?:top|parent|opener)\.postMessage$|\.contentWindow\.postMessage$|(?:^|\.)frames(?:\.\[DYNAMIC\]|\.[^.]+)\.postMessage$/;

function parseSafe(code) {
  const baseOpts = {
    ecmaVersion: "latest",
    locations: true,
    ranges: true,
    allowHashBang: true,
    allowAwaitOutsideFunction: true,
  };

  try {
    return {
      ast: acorn.parse(code, { ...baseOpts, sourceType: "module" }),
      parseMode: "strict",
    };
  } catch {
    try {
      return {
        ast: acorn.parse(code, { ...baseOpts, sourceType: "script" }),
        parseMode: "strict",
      };
    } catch {
      try {
        return {
          ast: acornLoose.parse(code, baseOpts),
          parseMode: "loose",
        };
      } catch {
        return { ast: null, parseMode: "regex-fallback" };
      }
    }
  }
}

function walkSimple(ast, visitors) {
  if (!ast) return;
  try {
    acornWalk.simple(ast, visitors);
    return;
  } catch {
    // Fall back to universal recursive walker for non-standard or loose ESTree nodes
  }

  (function visit(node) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) visit(node[i]);
      return;
    }
    if (typeof node.type === "string" && typeof visitors[node.type] === "function") {
      visitors[node.type](node);
    }
    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (k === "loc" || k === "start" || k === "end" || k === "range" || k === "type") continue;
      const child = node[k];
      if (child && typeof child === "object") visit(child);
    }
  })(ast);
}

function resolveMemberPath(node, aliases) {
  if (!node) return null;
  if (node.type === "ChainExpression") return resolveMemberPath(node.expression, aliases);
  if (node.type === "Identifier") return aliases.get(node.name) ?? node.name;
  if (node.type === "MemberExpression") {
    const obj = resolveMemberPath(node.object, aliases);
    if (!obj) return null;
    if (!node.computed && node.property?.type === "Identifier") {
      return `${obj}.${node.property.name}`;
    }
    if (
      node.computed &&
      node.property?.type === "Literal" &&
      typeof node.property.value === "string"
    ) {
      return `${obj}.${node.property.value}`;
    }
    return `${obj}.[DYNAMIC]`;
  }
  return null;
}

function normalizeApi(path) {
  if (!path) return "";
  return path
    .replace(/^(globalThis|self|window)\./, "")
    .replace(/^browser\./, "chrome.");
}

function isLikelyTargetOriginArg(argNode, aliases) {
  if (!argNode) return false;
  if (argNode.type === "ArrayExpression" || argNode.type === "ObjectExpression") {
    return false;
  }
  if (argNode.type === "Literal" && typeof argNode.value === "string") {
    return true;
  }
  if (argNode.type === "TemplateLiteral") {
    return true;
  }
  if (argNode.type === "BinaryExpression" && argNode.operator === "+") {
    return (
      isLikelyTargetOriginArg(argNode.left, aliases) ||
      isLikelyTargetOriginArg(argNode.right, aliases)
    );
  }
  if (argNode.type === "ConditionalExpression") {
    return (
      isLikelyTargetOriginArg(argNode.consequent, aliases) ||
      isLikelyTargetOriginArg(argNode.alternate, aliases)
    );
  }
  const path = resolveMemberPath(argNode, aliases) ?? "";
  if (/(?:^|\.)(?:origin|targetOrigin|href)$/i.test(path)) {
    return true;
  }
  return false;
}

function isWindowPostMessageCall(callNode, rawCallee, api, aliases) {
  if (api !== "postMessage" && !api.endsWith(".postMessage")) {
    return false;
  }
  if (NON_WINDOW_POSTMESSAGE_RE.test(rawCallee) || NON_WINDOW_POSTMESSAGE_RE.test(api)) {
    return false;
  }
  if (EXPLICIT_WINDOW_POSTMESSAGE_RE.test(rawCallee) || EXPLICIT_WINDOW_POSTMESSAGE_RE.test(api)) {
    return true;
  }
  if ((callNode.arguments?.length ?? 0) >= 2) {
    return isLikelyTargetOriginArg(callNode.arguments[1], aliases);
  }
  return false;
}

function extractKeysFromPayload(argNode) {
  const keys = [];
  if (!argNode) return ["*"];

  if (argNode.type === "Literal" && typeof argNode.value === "string" && argNode.value.length > 0) {
    return [argNode.value];
  }

  if (argNode.type === "ObjectExpression") {
    for (const prop of argNode.properties ?? []) {
      if (prop.type !== "Property") continue;
      const keyName = prop.key?.type === "Identifier" ? prop.key.name : prop.key?.value;
      if (typeof keyName === "string" && KEY_PROP_NAMES.has(keyName)) {
        if (
          prop.value?.type === "Literal" &&
          typeof prop.value.value === "string" &&
          prop.value.value.length > 0
        ) {
          keys.push(prop.value.value);
        }
      }
    }
  }

  return keys.length > 0 ? [...new Set(keys)] : ["*"];
}

function extractStorageKeys(argNode) {
  if (!argNode) return ["*"];
  if (argNode.type === "Literal" && typeof argNode.value === "string" && argNode.value.length > 0) {
    return [argNode.value];
  }

  if (argNode.type === "ArrayExpression") {
    const items = (argNode.elements ?? [])
      .filter((e) => e?.type === "Literal" && typeof e.value === "string" && e.value.length > 0)
      .map((e) => e.value);
    return items.length > 0 ? [...new Set(items)] : ["*"];
  }

  if (argNode.type === "ObjectExpression") {
    const props = (argNode.properties ?? [])
      .filter((p) => p.type === "Property")
      .map((p) => (p.key?.type === "Identifier" ? p.key.name : String(p.key?.value ?? "")))
      .filter(Boolean);
    return props.length > 0 ? [...new Set(props)] : ["*"];
  }

  return ["*"];
}

/**
 * Extracts static-quasi URLs from ES6 TemplateLiterals such as
 * `https://api.example.com/v1/users/${id}` -> "https://api.example.com/v1/users/${...}"
 * as well as any complete URLs embedded inside individual template quasis.
 */
function extractUrlsFromTemplateLiteral(node) {
  const quasis = node?.quasis ?? [];
  if (quasis.length === 0) return [];

  const found = [];
  const firstRaw = String(quasis[0]?.value?.cooked ?? quasis[0]?.value?.raw ?? "").trim();

  if (/^(https?|wss?):\/\//i.test(firstRaw)) {
    const assembledParts = [];
    for (let i = 0; i < quasis.length; i++) {
      const part = String(quasis[i]?.value?.cooked ?? quasis[i]?.value?.raw ?? "");
      assembledParts.push(part);
      if (i < quasis.length - 1) {
        assembledParts.push("${...}");
      }
    }
    const candidate = assembledParts.join("").trim();
    // Stop at first whitespace so multiline HTML templates don't get captured as one URL
    const token = candidate.split(/\s+/)[0];
    if (token && URL_LITERAL_RE.test(token)) {
      found.push(token);
      return found;
    }
  }

  for (let i = 0; i < quasis.length; i++) {
    const part = String(quasis[i]?.value?.cooked ?? quasis[i]?.value?.raw ?? "");
    if (!part.includes("://")) continue;
    URL_EMBEDDED_RE.lastIndex = 0;
    let m;
    while ((m = URL_EMBEDDED_RE.exec(part)) !== null) {
      found.push(m[0]);
    }
  }

  return found;
}

function inspectHandlerBody(handlerNode, aliases) {
  const keys = new Set();
  const sinks = new Set();
  let checksOriginOrSource = false;
  let hasDynamicChromeDispatch = false;

  if (!handlerNode) {
    return {
      keys: ["*"],
      sinks: [],
      checksOriginOrSource,
      hasDynamicChromeDispatch,
      handlerStartLine: null,
      handlerEndLine: null,
    };
  }

  walkSimple(handlerNode, {
    SwitchCase(node) {
      if (node.test?.type === "Literal" && typeof node.test.value === "string" && node.test.value.length > 0) {
        keys.add(node.test.value);
      }
    },
    BinaryExpression(node) {
      if (node.operator !== "===" && node.operator !== "==" && node.operator !== "!==" && node.operator !== "!=") {
        return;
      }
      const leftPath = resolveMemberPath(node.left, aliases) ?? "";
      const rightPath = resolveMemberPath(node.right, aliases) ?? "";
      const lit =
        node.left?.type === "Literal" && typeof node.left.value === "string"
          ? node.left.value
          : node.right?.type === "Literal" && typeof node.right.value === "string"
            ? node.right.value
            : null;

      const leftProp = leftPath.split(".").pop() ?? "";
      const rightProp = rightPath.split(".").pop() ?? "";
      if (lit && (KEY_PROP_NAMES.has(leftProp) || KEY_PROP_NAMES.has(rightProp))) {
        keys.add(lit);
      }
      if (/\.(origin|source|id|url)$/.test(leftPath) || /\.(origin|source|id|url)$/.test(rightPath)) {
        checksOriginOrSource = true;
      }
    },
    MemberExpression(node) {
      const path = normalizeApi(resolveMemberPath(node, aliases));
      if (path === "document.cookie") {
        sinks.add("document.cookie");
      }
      if (/\.(origin|source|id)$/.test(path)) {
        checksOriginOrSource = true;
      }
      if (path.startsWith("chrome.[DYNAMIC]")) {
        hasDynamicChromeDispatch = true;
      }
      if (node.computed && node.object?.type === "MemberExpression") {
        const parent = normalizeApi(resolveMemberPath(node.object, aliases));
        if (parent.startsWith("chrome.")) {
          hasDynamicChromeDispatch = true;
        }
      }
    },
    CallExpression(node) {
      const callee = normalizeApi(resolveMemberPath(node.callee, aliases));
      for (const sink of PRIVILEGED_SINKS) {
        if (callee === sink || callee.startsWith(`${sink}.`)) {
          sinks.add(callee);
        }
      }
    },
    NewExpression(node) {
      const callee = normalizeApi(resolveMemberPath(node.callee, aliases));
      if (callee === "XMLHttpRequest" || callee === "WebSocket" || callee === "Function") {
        sinks.add(callee);
      }
    },
  });

  return {
    keys: keys.size > 0 ? [...keys] : ["*"],
    sinks: [...sinks],
    checksOriginOrSource,
    hasDynamicChromeDispatch,
    handlerStartLine: handlerNode.loc?.start?.line ?? null,
    handlerEndLine: handlerNode.loc?.end?.line ?? null,
  };
}

function detectWrapperBody(fnName, bodyNode, aliases, messageWrappers) {
  if (!fnName || !bodyNode) return;
  walkSimple(bodyNode, {
    CallExpression(node) {
      const rawCallee = resolveMemberPath(node.callee, aliases);
      if (!rawCallee) return;
      const api = normalizeApi(rawCallee);
      if (api === "chrome.runtime.sendMessage" || api === "chrome.tabs.sendMessage") {
        messageWrappers.set(fnName, { channel: "runtime.message", wrappedApi: api });
      } else if (isWindowPostMessageCall(node, rawCallee, api, aliases)) {
        messageWrappers.set(fnName, { channel: "window.message", wrappedApi: "window.postMessage" });
      }
    },
  });
}

function runRegexFallback(filePath, code, primaryContext) {
  const sinks = [];
  const urls = [];
  const seenUrls = new Set();
  const lines = code.split("\n");

  const patterns = [
    { re: /\beval\s*\(/g, label: "eval()", category: "RHC/EVAL", severity: "HIGH" },
    { re: /\bnew\s+Function\s*\(/g, label: "new Function()", category: "RHC/EVAL", severity: "HIGH" },
    { re: /\bimportScripts\s*\(/g, label: "importScripts()", category: "RHC/EVAL", severity: "HIGH" },
    { re: /\b(chrome|browser)\.cookies\./g, label: "chrome.cookies", category: "CHROME_API", severity: "HIGH" },
    { re: /\b(chrome|browser)\.scripting\./g, label: "chrome.scripting", category: "CHROME_API", severity: "HIGH" },
    { re: /\bdocument\.cookie\b/g, label: "document.cookie", category: "DOM", severity: "HIGH" },
    { re: /\bnavigator\.clipboard\./g, label: "navigator.clipboard", category: "DOM", severity: "MEDIUM" },
    { re: /\bfetch\s*\(/g, label: "fetch", category: "NETWORK", severity: "MEDIUM" },
  ];

  for (let idx = 0; idx < lines.length; idx++) {
    const lineText = lines[idx];
    const lineNum = idx + 1;
    for (const p of patterns) {
      p.re.lastIndex = 0;
      if (p.re.test(lineText)) {
        sinks.push({
          line: lineNum,
          column: 0,
          label: p.label,
          category: p.category,
          severity: p.severity,
          snippet: lineText.trim().slice(0, 140),
        });
      }
    }

    const urlMatches = lineText.match(/https?:\/\/[^\s"'`<>]{4,}|wss?:\/\/[^\s"'`<>]{4,}/gi);
    if (urlMatches) {
      for (const u of urlMatches) {
        if (!seenUrls.has(u)) {
          seenUrls.add(u);
          urls.push({ url: u, file: filePath, line: lineNum, context: primaryContext });
        }
      }
    }
  }

  return {
    parseMode: "regex-fallback",
    sinks,
    endpoints: [],
    findings: [
      {
        severity: "LOW",
        ruleId: "AST_PARSE_FALLBACK",
        file: filePath,
        line: 1,
        context: primaryContext,
        message: "File could not be parsed into an AST; scanned with lightweight regex fallback.",
      },
    ],
    dynamicContexts: [],
    urls,
  };
}

/**
 * Extracts all external HTTP(S)/WS URLs from CSS files (classified reactively by urlClassifier.js).
 */
export function extractUrlsFromCss(filePath, cssContent, primaryContext = "UNKNOWN") {
  if (!cssContent) return [];
  const results = [];
  const seen = new Set();
  const lines = cssContent.split("\n");

  for (let i = 0; i < lines.length; i++) {
    CSS_URL_RE.lastIndex = 0;
    let match;
    while ((match = CSS_URL_RE.exec(lines[i])) !== null) {
      const url = (match[1] || match[2] || "").trim();
      if (!url || seen.has(url)) continue;
      seen.add(url);
      results.push({
        url,
        file: filePath,
        line: i + 1,
        context: primaryContext,
      });
    }
  }

  return results;
}

/**
 * Single-pass Acorn (+ acorn-loose fallback) analyzer extracting sinks, bridge endpoints,
 * chrome/browser aliases, custom wrapper functions, boundary findings, string + TemplateLiteral
 * URLs (all retained for reactive urlClassifier.js triage), and dynamic injections.
 */
export function analyzeJavaScriptFile(filePath, code, primaryContext) {
  const { ast, parseMode } = parseSafe(code);
  if (!ast) {
    return runRegexFallback(filePath, code, primaryContext);
  }

  const lines = code.split("\n");
  const aliases = new Map();
  const messageWrappers = new Map();
  const sinks = [];
  const endpoints = [];
  const findings = [];
  const dynamicContexts = [];
  const urls = [];
  const seenUrls = new Set();
  const cookieWriteNodes = new WeakSet();

  const getSnippet = (line) => (lines[line - 1] ?? "").trim().slice(0, 140);

  const recordUrl = (rawUrl, line) => {
    const clean = String(rawUrl ?? "").trim();
    if (!clean || seenUrls.has(clean)) return;
    seenUrls.add(clean);
    urls.push({
      url: clean,
      file: filePath,
      line,
      context: primaryContext,
    });
  };

  const addSink = (line, column, label, category, severity) => {
    sinks.push({
      line,
      column,
      label,
      category,
      severity,
      snippet: getSnippet(line),
    });
  };

  if (parseMode === "loose") {
    findings.push({
      severity: "LOW",
      ruleId: "LOOSE_AST_PARSE",
      file: filePath,
      line: 1,
      context: primaryContext,
      message: "File required acorn-loose syntax recovery; inspect manually for obfuscation or syntax quirks.",
    });
  }

  // Pass 1: Collect chrome/browser aliases, simple destructuring, and custom sendMessage wrappers
  walkSimple(ast, {
    VariableDeclarator(node) {
      if (!node.init) return;

      if (node.id?.type === "Identifier") {
        const target = resolveMemberPath(node.init, aliases);
        if (target && /^(globalThis\.|self\.|window\.)?(chrome|browser)\b/.test(target)) {
          aliases.set(node.id.name, normalizeApi(target));
        } else if (
          node.init.type === "ArrowFunctionExpression" ||
          node.init.type === "FunctionExpression"
        ) {
          detectWrapperBody(node.id.name, node.init.body, aliases, messageWrappers);
        }
      } else if (node.id?.type === "ObjectPattern") {
        const target = resolveMemberPath(node.init, aliases);
        if (target && /^(globalThis\.|self\.|window\.)?(chrome|browser)\b/.test(target)) {
          const base = normalizeApi(target);
          for (const prop of node.id.properties ?? []) {
            if (
              prop.type === "Property" &&
              prop.key?.type === "Identifier" &&
              prop.value?.type === "Identifier"
            ) {
              aliases.set(prop.value.name, `${base}.${prop.key.name}`);
            }
          }
        }
      }
    },
    FunctionDeclaration(node) {
      if (node.id?.name && node.body) {
        detectWrapperBody(node.id.name, node.body, aliases, messageWrappers);
      }
    },
    AssignmentExpression(node) {
      if (node.left?.type === "MemberExpression") {
        const leftPath = normalizeApi(resolveMemberPath(node.left, aliases));
        if (leftPath === "document.cookie") {
          cookieWriteNodes.add(node.left);
        }
      }
    },
  });

  // Pass 2: Extract sinks, bridges, boundary flaws, dynamic injections, and URLs
  let seq = 0;

  walkSimple(ast, {
    Literal(node) {
      if (typeof node.value === "string" && URL_LITERAL_RE.test(node.value)) {
        recordUrl(node.value, node.loc?.start.line ?? 1);
      }
    },

    TemplateLiteral(node) {
      const extracted = extractUrlsFromTemplateLiteral(node);
      if (extracted.length > 0) {
        const line = node.loc?.start.line ?? 1;
        for (let i = 0; i < extracted.length; i++) {
          recordUrl(extracted[i], line);
        }
      }
    },

    AssignmentExpression(node) {
      if (node.left?.type === "MemberExpression") {
        const prop = node.left.property?.name ?? node.left.property?.value;
        const leftPath = normalizeApi(resolveMemberPath(node.left, aliases));
        const line = node.loc?.start.line ?? 1;
        const column = node.loc?.start.column ?? 0;

        if (leftPath === "document.cookie") {
          addSink(line, column, "document.cookie (write)", "DOM", "HIGH");
        } else if (DOM_SINK_PROPS.has(prop)) {
          addSink(line, column, prop, "DOM", "MEDIUM");
        }
      }
    },

    MemberExpression(node) {
      if (cookieWriteNodes.has(node)) return;
      const path = normalizeApi(resolveMemberPath(node, aliases));
      if (path === "document.cookie") {
        addSink(
          node.loc?.start.line ?? 1,
          node.loc?.start.column ?? 0,
          "document.cookie",
          "DOM",
          "HIGH"
        );
      }
    },

    NewExpression(node) {
      const callee = normalizeApi(resolveMemberPath(node.callee, aliases));
      const line = node.loc?.start.line ?? 1;
      const column = node.loc?.start.column ?? 0;

      if (callee === "Function") {
        addSink(line, column, "new Function()", "RHC/EVAL", "HIGH");
        findings.push({
          severity: "HIGH",
          ruleId: "DYNAMIC_CODE_EXECUTION",
          file: filePath,
          line,
          context: primaryContext,
          message: "new Function() dynamically compiles code (MV3 Remotely Hosted Code / CSP red flag).",
        });
      } else if (callee === "WebSocket" || callee === "XMLHttpRequest") {
        addSink(line, column, `new ${callee}()`, "NETWORK", "MEDIUM");
      }
    },

    CallExpression(node) {
      const rawCallee = resolveMemberPath(node.callee, aliases);
      if (!rawCallee) return;

      const api = normalizeApi(rawCallee);
      const line = node.loc?.start.line ?? 1;
      const column = node.loc?.start.column ?? 0;

      const pushEndpoint = (
        channel,
        role,
        keys,
        nearbySinks = [],
        apiLabel = api,
        handlerRange = null
      ) => {
        endpoints.push({
          id: `${filePath}:${line}:${++seq}`,
          file: filePath,
          line,
          column,
          context: primaryContext,
          channel,
          role,
          api: apiLabel,
          keys,
          nearbySinks,
          handlerStartLine: handlerRange?.handlerStartLine ?? null,
          handlerEndLine: handlerRange?.handlerEndLine ?? null,
          snippet: getSnippet(line),
        });
      };

      // Sensitive Sink Classification
      if (api === "eval") {
        addSink(line, column, "eval()", "RHC/EVAL", "HIGH");
        findings.push({
          severity: "HIGH",
          ruleId: "EVAL_EXECUTION",
          file: filePath,
          line,
          context: primaryContext,
          message: "eval() detected (Remotely Hosted Code or dynamic execution risk).",
        });
      } else if (api === "importScripts") {
        addSink(line, column, "importScripts()", "RHC/EVAL", "HIGH");
        const hasRemoteOrDynamic = (node.arguments ?? []).some(
          (arg) =>
            arg.type !== "Literal" ||
            (typeof arg.value === "string" && /^https?:\/\//i.test(arg.value))
        );
        if (hasRemoteOrDynamic) {
          findings.push({
            severity: "HIGH",
            ruleId: "DYNAMIC_IMPORT_SCRIPTS",
            file: filePath,
            line,
            context: primaryContext,
            message: "importScripts() invoked with a remote URL or dynamic path expression.",
          });
        }
      } else if (
        (api === "setTimeout" || api === "setInterval") &&
        node.arguments[0]?.type === "Literal" &&
        typeof node.arguments[0].value === "string"
      ) {
        addSink(line, column, `${api}(string)`, "RHC/EVAL", "HIGH");
        findings.push({
          severity: "HIGH",
          ruleId: "STRING_TIMER_EVAL",
          file: filePath,
          line,
          context: primaryContext,
          message: `${api}() invoked with a string argument (implicit eval).`,
        });
      } else if (
        api === "document.createElement" &&
        node.arguments[0]?.type === "Literal" &&
        typeof node.arguments[0].value === "string" &&
        node.arguments[0].value.toLowerCase() === "scr" + "ipt"
      ) {
        addSink(line, column, 'createElement("scr' + 'ipt")', "RHC/EVAL", "HIGH");
      } else if (api === "$.getScript" || api === "jQuery.getScript") {
        addSink(line, column, `${api}()`, "RHC/EVAL", "HIGH");
        findings.push({
          severity: "HIGH",
          ruleId: "JQUERY_GET_SCRIPT",
          file: filePath,
          line,
          context: primaryContext,
          message: `${api}() fetches and executes external JavaScript (Remotely Hosted Code risk).`,
        });
      } else if (
        api === "$.ajax" ||
        api === "$.get" ||
        api === "$.post" ||
        api === "$.getJSON" ||
        api === "jQuery.ajax" ||
        api === "jQuery.get" ||
        api === "jQuery.post" ||
        api === "jQuery.getJSON"
      ) {
        addSink(line, column, api, "NETWORK", "MEDIUM");
      } else if (api === "document.write" || api === "document.writeln") {
        addSink(line, column, api, "DOM", "MEDIUM");
      } else if (api.startsWith("navigator.clipboard.")) {
        const isRead = api === "navigator.clipboard.read" || api === "navigator.clipboard.readText";
        addSink(line, column, api, "DOM", isRead ? "HIGH" : "MEDIUM");
      } else if (api === "fetch" || api === "navigator.sendBeacon") {
        addSink(line, column, api, "NETWORK", "MEDIUM");
      } else if (api === "chrome.runtime.setUninstallURL") {
        addSink(line, column, api, "CHROME_API", "MEDIUM");
      } else if (
        api.startsWith("chrome.cookies.") ||
        api.startsWith("chrome.scripting.") ||
        api.startsWith("chrome.declarativeNetRequest.") ||
        api.startsWith("chrome.webRequest.") ||
        api.startsWith("chrome.debugger.") ||
        api.startsWith("chrome.proxy.") ||
        api.startsWith("chrome.tabs.executeScript") ||
        api.startsWith("chrome.offscreen.")
      ) {
        addSink(line, column, api, "CHROME_API", "HIGH");
      } else if (
        api.startsWith("chrome.history.") ||
        api.startsWith("chrome.downloads.") ||
        api.startsWith("chrome.tabs.update")
      ) {
        addSink(line, column, api, "CHROME_API", "MEDIUM");
      }

      // A. Runtime & Tab Messaging Senders (Direct + Custom Wrappers)
      if (api === "chrome.runtime.sendMessage" || api === "chrome.tabs.sendMessage") {
        addSink(line, column, api, "BRIDGE", "INFO");
        const firstArg = node.arguments[0];
        const isExtIdTarget =
          api === "chrome.runtime.sendMessage" &&
          node.arguments.length >= 2 &&
          firstArg?.type === "Literal" &&
          typeof firstArg.value === "string" &&
          EXTENSION_ID_RE.test(firstArg.value);

        const payloadArg =
          api === "chrome.tabs.sendMessage" || isExtIdTarget
            ? node.arguments[1]
            : firstArg;

        pushEndpoint(
          isExtIdTarget ? "external.message" : "runtime.message",
          "sender",
          extractKeysFromPayload(payloadArg)
        );
      } else if (messageWrappers.has(api)) {
        const wrapped = messageWrappers.get(api);
        addSink(line, column, `${api}() [wrapper]`, "BRIDGE", "INFO");
        pushEndpoint(
          wrapped.channel,
          "sender",
          extractKeysFromPayload(node.arguments[0]),
          [],
          `${api} -> ${wrapped.wrappedApi}`
        );
      }

      // B. Runtime & External Message Receivers
      if (
        api === "chrome.runtime.onMessage.addListener" ||
        api === "chrome.runtime.onMessageExternal.addListener"
      ) {
        addSink(line, column, api, "BRIDGE", "INFO");
        const isExternal = api.includes("External");
        const info = inspectHandlerBody(node.arguments[0], aliases);
        pushEndpoint(
          isExternal ? "external.message" : "runtime.message",
          "receiver",
          info.keys,
          info.sinks,
          api,
          info
        );

        if (isExternal && !info.checksOriginOrSource) {
          findings.push({
            severity: "HIGH",
            ruleId: "UNVALIDATED_EXTERNAL_MESSAGE",
            file: filePath,
            line,
            context: primaryContext,
            message: "onMessageExternal listener does not validate sender.id or sender.origin.",
          });
        }
        if (info.hasDynamicChromeDispatch) {
          findings.push({
            severity: "CRITICAL",
            ruleId: "DYNAMIC_CHROME_API_PROXY",
            file: filePath,
            line,
            context: primaryContext,
            message: "Message handler dynamically dispatches chrome[namespace][method] calls.",
          });
        }
      }

      // C. Long-Lived Ports
      if (api === "chrome.runtime.connect" || api === "chrome.tabs.connect") {
        addSink(line, column, api, "BRIDGE", "INFO");
        const infoArg = api === "chrome.tabs.connect" ? node.arguments[1] : node.arguments[0];
        pushEndpoint("runtime.port", "sender", extractKeysFromPayload(infoArg));
      }
      if (
        api === "chrome.runtime.onConnect.addListener" ||
        api === "chrome.runtime.onConnectExternal.addListener"
      ) {
        addSink(line, column, api, "BRIDGE", "INFO");
        const isExternal = api.includes("External");
        const info = inspectHandlerBody(node.arguments[0], aliases);
        pushEndpoint("runtime.port", "receiver", info.keys, info.sinks, api, info);

        if (isExternal && !info.checksOriginOrSource) {
          findings.push({
            severity: "HIGH",
            ruleId: "UNVALIDATED_EXTERNAL_PORT",
            file: filePath,
            line,
            context: primaryContext,
            message: "onConnectExternal listener does not validate port.sender.id or origin.",
          });
        }
      }

      // D. Window postMessage Bridge
      if (isWindowPostMessageCall(node, rawCallee, api, aliases)) {
        const displayApi = api === "postMessage" ? "window.postMessage" : api;
        addSink(line, column, displayApi, "BRIDGE", "INFO");
        pushEndpoint("window.message", "sender", extractKeysFromPayload(node.arguments[0]), [], displayApi);
      }
      if (
        (api === "addEventListener" || api === "window.addEventListener" || api === "self.addEventListener") &&
        node.arguments[0]?.type === "Literal" &&
        node.arguments[0].value === "message"
      ) {
        addSink(line, column, 'addEventListener("message")', "BRIDGE", "INFO");
        const info = inspectHandlerBody(node.arguments[1], aliases);
        pushEndpoint("window.message", "receiver", info.keys, info.sinks, api, info);

        if (!info.checksOriginOrSource) {
          findings.push({
            severity: primaryContext === "CS_ISOLATED" ? "HIGH" : "MEDIUM",
            ruleId: "WINDOW_MESSAGE_NO_ORIGIN_CHECK",
            file: filePath,
            line,
            context: primaryContext,
            message: "window message listener lacks event.origin or event.source validation.",
          });
        }
      }

      // E. Shared Storage Bridge
      if (/^chrome\.storage\.(local|sync|session)\.set$/.test(api)) {
        pushEndpoint("storage", "sender", extractStorageKeys(node.arguments[0]));
      }
      if (/^chrome\.storage\.(local|sync|session)\.get$/.test(api)) {
        pushEndpoint("storage", "receiver", extractStorageKeys(node.arguments[0]));
      }
      if (api === "chrome.storage.onChanged.addListener") {
        addSink(line, column, api, "BRIDGE", "INFO");
        const info = inspectHandlerBody(node.arguments[0], aliases);
        pushEndpoint("storage", "receiver", info.keys, info.sinks, api, info);
      }

      // F. Dynamic Script Injection & Offscreen Document Context Discovery
      if (api === "chrome.scripting.executeScript" && node.arguments[0]?.type === "ObjectExpression") {
        let world = "CS_ISOLATED";
        const injectedFiles = [];
        for (const prop of node.arguments[0].properties ?? []) {
          if (prop.type !== "Property") continue;
          const propName = prop.key?.name ?? prop.key?.value;
          if (propName === "world" && prop.value?.value === "MAIN") {
            world = "CS_MAIN";
          }
          if (propName === "files" && prop.value?.type === "ArrayExpression") {
            for (const el of prop.value.elements ?? []) {
              if (el?.type === "Literal" && typeof el.value === "string") {
                injectedFiles.push(normalizePath(el.value));
              }
            }
          }
        }
        for (const f of injectedFiles) {
          dynamicContexts.push({ file: f, context: world, isHtml: false });
        }
      }

      if (api === "chrome.tabs.executeScript") {
        const optsArg = node.arguments.length >= 2 ? node.arguments[1] : node.arguments[0];
        if (optsArg?.type === "ObjectExpression") {
          for (const prop of optsArg.properties ?? []) {
            if (prop.type !== "Property") continue;
            const propName = prop.key?.name ?? prop.key?.value;
            if (propName === "file" && prop.value?.type === "Literal" && typeof prop.value.value === "string") {
              dynamicContexts.push({
                file: normalizePath(prop.value.value),
                context: "CS_ISOLATED",
                isHtml: false,
              });
            }
          }
        }
      }

      if (api === "chrome.offscreen.createDocument" && node.arguments[0]?.type === "ObjectExpression") {
        for (const prop of node.arguments[0].properties ?? []) {
          if (prop.type !== "Property") continue;
          const propName = prop.key?.name ?? prop.key?.value;
          if (propName === "url" && prop.value?.type === "Literal" && typeof prop.value.value === "string") {
            dynamicContexts.push({
              file: normalizePath(prop.value.value),
              context: "OFFSCREEN",
              isHtml: true,
            });
          }
        }
      }
    },
  });

  return {
    parseMode,
    sinks,
    endpoints,
    findings,
    dynamicContexts,
    urls,
  };
}