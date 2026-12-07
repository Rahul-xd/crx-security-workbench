import * as acorn from "acorn";
import { analyze as analyzeScope } from "eslint-scope";
import { KEYS as visitorKeys } from "eslint-visitor-keys";

export const SYMBOL_INDEX_LIMITS = {
  MAX_BYTES: 1.2 * 1024 * 1024,
  MAX_DEFS: 12000,
  MAX_REFS: 50000,
};

const MAX_SNIPPET_CHARS = 140;

function getLineSnippet(lines, lineNumber) {
  const raw = lines[lineNumber - 1] ?? "";
  const trimmed = raw.trim();
  if (trimmed.length <= MAX_SNIPPET_CHARS) return trimmed;
  return `${trimmed.slice(0, MAX_SNIPPET_CHARS - 3)}...`;
}

function resolveDefKind(def) {
  if (!def || typeof def.type !== "string") return "var";
  switch (def.type) {
    case "Variable": {
      const parentKind = def.parent?.kind;
      if (typeof parentKind === "string" && parentKind.length > 0) {
        return parentKind;
      }
      return "var";
    }
    case "FunctionName":
      return "function";
    case "ClassName":
      return "class";
    case "Parameter":
      return "param";
    case "ImportBinding":
      return "import";
    case "CatchClause":
      return "catch";
    default:
      return def.type.toLowerCase();
  }
}

function hasValidNodeBounds(node) {
  return Boolean(
    node &&
      typeof node.name === "string" &&
      Array.isArray(node.range) &&
      typeof node.range[0] === "number" &&
      typeof node.range[1] === "number" &&
      node.loc?.start &&
      typeof node.loc.start.line === "number" &&
      typeof node.loc.start.column === "number"
  );
}

function parseStrictAst(code) {
  const baseOptions = {
    ecmaVersion: "latest",
    locations: true,
    ranges: true,
    allowHashBang: true,
    allowAwaitOutsideFunction: true,
  };

  try {
    return {
      ast: acorn.parse(code, { ...baseOptions, sourceType: "module" }),
      sourceType: "module",
    };
  } catch {
    try {
      return {
        ast: acorn.parse(code, { ...baseOptions, sourceType: "script" }),
        sourceType: "script",
      };
    } catch {
      return null;
    }
  }
}

function binarySearchByOffset(items, offset) {
  if (!Array.isArray(items) || items.length === 0) return null;
  let lo = 0;
  let hi = items.length - 1;

  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const item = items[mid];
    if (offset < item.start) {
      hi = mid - 1;
    } else if (offset > item.end) {
      lo = mid + 1;
    } else {
      return item;
    }
  }

  return null;
}

function lookupDefById(defs, defId) {
  if (!Array.isArray(defs) || typeof defId !== "string") return null;
  if (defId.startsWith("d")) {
    const idx = Number(defId.slice(1));
    if (Number.isInteger(idx) && idx >= 0 && idx < defs.length && defs[idx].id === defId) {
      return defs[idx];
    }
  }
  for (let i = 0; i < defs.length; i += 1) {
    if (defs[i].id === defId) return defs[i];
  }
  return null;
}

/**
 * Parses JavaScript strictly with Acorn and runs eslint-scope to produce a
 * 100% flat, clone-safe serializable symbol index ({ ok, defs, refs }).
 * Never passes acorn-loose ASTs into eslint-scope and never returns AST/Scope objects.
 */
export function indexFileSymbols(code) {
  if (typeof code !== "string" || code.length > SYMBOL_INDEX_LIMITS.MAX_BYTES) {
    return {
      ok: false,
      reason: "exceeds_size_limit",
      defs: [],
      refs: [],
    };
  }

  const parsed = parseStrictAst(code);
  if (!parsed) {
    return {
      ok: false,
      reason: "parse_failed",
      defs: [],
      refs: [],
    };
  }

  if (typeof analyzeScope !== "function") {
    return {
      ok: false,
      reason: "scope_failed",
      defs: [],
      refs: [],
    };
  }

  let scopeManager = null;
  try {
    scopeManager = analyzeScope(parsed.ast, {
      ecmaVersion: 2024,
      sourceType: parsed.sourceType,
      ignoreEval: true,
      childVisitorKeys: visitorKeys,
      fallback: "iteration",
    });
  } catch {
    return {
      ok: false,
      reason: "scope_failed",
      defs: [],
      refs: [],
    };
  }

  const lines = code.split(/\r?\n/);
  const scopes = Array.isArray(scopeManager?.scopes) ? scopeManager.scopes : [];

  // 1. Collect one canonical definition per resolved local Variable
  const rawDefEntries = [];
  const secondaryDefRefs = [];
  const seenVariables = new Set();
  const rawDefSpanSet = new Set();

  for (let s = 0; s < scopes.length; s += 1) {
    const scope = scopes[s];
    const variables = Array.isArray(scope?.variables) ? scope.variables : [];

    for (let v = 0; v < variables.length; v += 1) {
      const variable = variables[v];
      if (!variable || seenVariables.has(variable)) continue;
      seenVariables.add(variable);

      const varDefs = Array.isArray(variable.defs) ? variable.defs : [];
      if (varDefs.length === 0) continue;

      const validDefs = [];
      for (let d = 0; d < varDefs.length; d += 1) {
        const def = varDefs[d];
        if (!def || def.type === "ImplicitGlobalVariable") continue;
        if (!hasValidNodeBounds(def.name)) continue;
        validDefs.push(def);
      }

      if (validDefs.length === 0) continue;

      validDefs.sort((a, b) => a.name.range[0] - b.name.range[0]);
      const primary = validDefs[0];
      const [start, end] = primary.name.range;
      const spanKey = `${start}:${end}`;

      if (!rawDefSpanSet.has(spanKey)) {
        rawDefSpanSet.add(spanKey);
        rawDefEntries.push({
          variable,
          name: primary.name.name,
          kind: resolveDefKind(primary),
          start,
          end,
          line: primary.name.loc.start.line,
          column: primary.name.loc.start.column,
          snippet: getLineSnippet(lines, primary.name.loc.start.line),
        });
      }

      // Preserve re-declarations (e.g. duplicate `var x`) as write references
      for (let d = 1; d < validDefs.length; d += 1) {
        const extra = validDefs[d];
        secondaryDefRefs.push({
          variable,
          nameNode: extra.name,
        });
      }
    }
  }

  rawDefEntries.sort((a, b) => a.start - b.start || a.end - b.end);

  const defLimit = Math.min(rawDefEntries.length, SYMBOL_INDEX_LIMITS.MAX_DEFS);
  const defs = new Array(defLimit);
  const variableToDefId = new Map();
  const defSpanSet = new Set();

  for (let i = 0; i < defLimit; i += 1) {
    const entry = rawDefEntries[i];
    const id = `d${i}`;
    variableToDefId.set(entry.variable, id);
    defSpanSet.add(`${entry.start}:${entry.end}`);
    defs[i] = {
      id,
      name: entry.name,
      kind: entry.kind,
      start: entry.start,
      end: entry.end,
      line: entry.line,
      column: entry.column,
      snippet: entry.snippet,
    };
  }

  // 2. Collect all resolved local references (ignoring unresolved globals & def spans)
  const rawRefs = [];
  const refSpanSet = new Set();

  for (let s = 0; s < scopes.length; s += 1) {
    const scope = scopes[s];
    const references = Array.isArray(scope?.references) ? scope.references : [];

    for (let r = 0; r < references.length; r += 1) {
      const ref = references[r];
      if (!ref || !ref.resolved) continue;

      const defId = variableToDefId.get(ref.resolved);
      if (!defId) continue;

      const idNode = ref.identifier;
      if (!hasValidNodeBounds(idNode)) continue;

      const [start, end] = idNode.range;
      const spanKey = `${start}:${end}`;
      if (defSpanSet.has(spanKey) || refSpanSet.has(spanKey)) continue;

      refSpanSet.add(spanKey);
      const isWrite =
        typeof ref.isWrite === "function"
          ? Boolean(ref.isWrite())
          : ref.writeExpr != null;

      rawRefs.push({
        defId,
        name: idNode.name,
        start,
        end,
        line: idNode.loc.start.line,
        column: idNode.loc.start.column,
        isWrite,
        snippet: getLineSnippet(lines, idNode.loc.start.line),
      });
    }
  }

  for (let i = 0; i < secondaryDefRefs.length; i += 1) {
    const item = secondaryDefRefs[i];
    const defId = variableToDefId.get(item.variable);
    if (!defId) continue;

    const [start, end] = item.nameNode.range;
    const spanKey = `${start}:${end}`;
    if (defSpanSet.has(spanKey) || refSpanSet.has(spanKey)) continue;

    refSpanSet.add(spanKey);
    rawRefs.push({
      defId,
      name: item.nameNode.name,
      start,
      end,
      line: item.nameNode.loc.start.line,
      column: item.nameNode.loc.start.column,
      isWrite: true,
      snippet: getLineSnippet(lines, item.nameNode.loc.start.line),
    });
  }

  rawRefs.sort((a, b) => a.start - b.start || a.end - b.end);

  const refs =
    rawRefs.length > SYMBOL_INDEX_LIMITS.MAX_REFS
      ? rawRefs.slice(0, SYMBOL_INDEX_LIMITS.MAX_REFS)
      : rawRefs;

  return {
    ok: true,
    defs,
    refs,
  };
}

/**
 * O(log N) binary-search lookup over sorted defs and refs arrays.
 * Returns { hitType: "def" | "ref", def, refs } or null.
 */
export function findSymbolAtOffset(symbolIndex, offset) {
  if (
    !symbolIndex ||
    !symbolIndex.ok ||
    typeof offset !== "number" ||
    !Number.isFinite(offset)
  ) {
    return null;
  }

  const defs = symbolIndex.defs ?? [];
  const refs = symbolIndex.refs ?? [];

  const defHit = binarySearchByOffset(defs, offset);
  if (defHit) {
    const matchingRefs = refs.filter((r) => r.defId === defHit.id);
    return {
      hitType: "def",
      def: defHit,
      refs: matchingRefs,
    };
  }

  const refHit = binarySearchByOffset(refs, offset);
  if (refHit) {
    const def = lookupDefById(defs, refHit.defId);
    if (!def) return null;
    const matchingRefs = refs.filter((r) => r.defId === def.id);
    return {
      hitType: "ref",
      def,
      refs: matchingRefs,
    };
  }

  return null;
}