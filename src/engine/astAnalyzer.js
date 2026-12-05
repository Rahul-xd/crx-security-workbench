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
  "eval",
  "Function",
  "chrome.cookies",
  "chrome.scripting",
  "chrome.declarativeNetRequest",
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
const URL_LITERAL_RE = /^(https?|wss?):\/\/[^\s"'<>]{4,}/i;
const NOISE_URL_RE =
  /^https?:\/\/(www\.w3\.org|schemas\.|localhost|127\.0\.0\.1|example\.com|reactjs\.org|fb\.me|mozilla\.org\/MPL|opensource\.org)/i;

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
        if (prop.value?.type === "Literal" && typeof prop.value.value === "string" && prop.value.value.length > 0) {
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
  };
}

function detectWrapperBody(fnName, bodyNode, aliases, messageWrappers) {
  if (!fnName || !bodyNode) return;
  walkSimple(bodyNode, {
    CallExpression(node) {
      const api = normalizeApi(resolveMemberPath(node.callee, aliases));
      if (api === "chrome.runtime.sendMessage" || api === "chrome.tabs.sendMessage") {
        messageWrappers.set(fnName, { channel: "runtime.message", wrappedApi: api });
      } else if (api === "postMessage" || api === "window.postMessage") {
        messageWrappers.set(fnName, {
          channel: "window.message",
          wrappedApi: "window.postMessage",
        });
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
    { re: /\b(chrome|browser)\.cookies\./g, label: "chrome.cookies", category: "CHROME_API", severity: "HIGH" },
    { re: /\b(chrome|browser)\.scripting\./g, label: "chrome.scripting", category: "CHROME_API", severity: "HIGH" },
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

    const urlMatches = lineText.match(/https?:\/\/[^\s"'<>]{4,}|wss?:\/\/[^\s"'<>]{4,}/gi);
    if (urlMatches) {
      for (const u of urlMatches) {
        if (!NOISE_URL_RE.test(u) && !seenUrls.has(u)) {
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
 * Single-pass Acorn (+ acorn-loose fallback) analyzer extracting sinks, bridge endpoints,
 * chrome/browser aliases, custom wrapper functions, boundary findings, URLs, and dynamic injections.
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

  const getSnippet = (line) => (lines[line - 1] ?? "").trim().slice(0, 140);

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

  // Pass 1: Basic chrome/browser aliases, simple destructuring, and custom sendMessage wrappers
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
            if (prop.type === "Property" && prop.key?.type === "Identifier" && prop.value?.type === "Identifier") {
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
  });

  // Pass 2: Extract sinks, bridges, boundary flaws, dynamic injections, and URLs
  let seq = 0;

  walkSimple(ast, {
    Literal(node) {
      if (typeof node.value === "string" && URL_LITERAL_RE.test(node.value)) {
        if (!NOISE_URL_RE.test(node.value) && !seenUrls.has(node.value)) {
          seenUrls.add(node.value);
          urls.push({
            url: node.value,
            file: filePath,
            line: node.loc?.start.line ?? 1,
            context: primaryContext,
          });
        }
      }
    },

    AssignmentExpression(node) {
      if (node.left?.type === "MemberExpression") {
        const prop = node.left.property?.name ?? node.left.property?.value;
        if (DOM_SINK_PROPS.has(prop)) {
          addSink(
            node.loc?.start.line ?? 1,
            node.loc?.start.column ?? 0,
            prop,
            "DOM",
            "MEDIUM"
          );
        }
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

      const pushEndpoint = (channel, role, keys, nearbySinks = [], apiLabel = api) => {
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
        node.arguments[0].value.toLowerCase() === "script"
      ) {
        addSink(line, column, 'createElement("script")', "RHC/EVAL", "HIGH");
      } else if (api === "document.write" || api === "document.writeln") {
        addSink(line, column, api, "DOM", "MEDIUM");
      } else if (api === "fetch" || api === "navigator.sendBeacon") {
        addSink(line, column, api, "NETWORK", "MEDIUM");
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
          info.sinks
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
        pushEndpoint("runtime.port", "receiver", info.keys, info.sinks);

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
      if (
        api === "postMessage" ||
        api === "window.postMessage" ||
        api.endsWith(".postMessage")
      ) {
        addSink(
          line,
          column,
          api === "postMessage" ? "window.postMessage" : api,
          "BRIDGE",
          "INFO"
        );
        pushEndpoint("window.message", "sender", extractKeysFromPayload(node.arguments[0]));
      }
      if (
        (api === "window.addEventListener" ||
          api === "addEventListener" ||
          api === "self.addEventListener") &&
        node.arguments[0]?.type === "Literal" &&
        node.arguments[0].value === "message"
      ) {
        addSink(line, column, 'addEventListener("message")', "BRIDGE", "INFO");
        const info = inspectHandlerBody(node.arguments[1], aliases);
        pushEndpoint("window.message", "receiver", info.keys, info.sinks);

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
        pushEndpoint("storage", "receiver", info.keys, info.sinks);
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