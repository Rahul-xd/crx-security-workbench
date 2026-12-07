const HIGH_RISK_SINKS = [
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "navigator.sendBeacon",
  "chrome.cookies",
  "chrome.scripting",
  "chrome.declarativeNetRequest",
  "chrome.webRequest",
  "chrome.debugger",
  "chrome.proxy",
  "eval",
  "Function",
];

const UNTRUSTED_CONTEXTS = new Set(["CS_MAIN", "CS_ISOLATED", "WAR"]);
const CHAIN_UNTRUSTED_ORIGINS = new Set(["CS_MAIN", "WAR"]);
const SANDBOX_RELAY_CONTEXTS = new Set(["UI", "CS_ISOLATED"]);
const RISK_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };
const WILDCARD_RECEIVER_CONTEXT_PRIORITY = {
  SW: 0,
  CS_ISOLATED: 1,
  UI: 2,
  OFFSCREEN: 3,
  SANDBOX: 4,
  CS_MAIN: 5,
  WAR: 6,
  UNKNOWN: 7,
};
const MAX_WILDCARD_EDGES_PER_RECEIVER = 8;
const MAX_GLOBAL_WILDCARD_INFO_FLOWS = 60;
const MAX_MULTI_HOP_CHAINS = 25;

function getDangerousSinks(receiver) {
  return (receiver.nearbySinks ?? []).filter((sink) =>
    HIGH_RISK_SINKS.some((h) => sink === h || sink.startsWith(`${h}.`))
  );
}

function getChainTargetSinks(receiver) {
  const matched = [];
  const seen = new Set();

  for (const sink of receiver.nearbySinks ?? []) {
    const isHighRisk = HIGH_RISK_SINKS.some((h) => sink === h || sink.startsWith(`${h}.`));
    const isStorageSink = sink === "chrome.storage" || sink.startsWith("chrome.storage.");
    if ((isHighRisk || isStorageSink) && !seen.has(sink)) {
      seen.add(sink);
      matched.push(sink);
    }
  }

  return matched;
}

function scoreFlow(sender, receiver) {
  const dangerousSinks = getDangerousSinks(receiver);

  if (
    UNTRUSTED_CONTEXTS.has(sender.context) &&
    receiver.context === "SW" &&
    dangerousSinks.length > 0
  ) {
    return {
      risk: "CRITICAL",
      reason: `Untrusted ${sender.context} reaches privileged SW sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  if (sender.channel === "external.message" && dangerousSinks.length > 0) {
    return {
      risk: "CRITICAL",
      reason: `External message triggers privileged sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  if (
    (sender.context === "CS_MAIN" || sender.context === "WAR") &&
    receiver.context === "CS_ISOLATED"
  ) {
    return {
      risk: "HIGH",
      reason: `${sender.context} script bridges into privileged ISOLATED content script.`,
    };
  }

  if (sender.channel === "storage" && receiver.context === "SW" && dangerousSinks.length > 0) {
    return {
      risk: "HIGH",
      reason: `Async storage handoff reaches SW sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  if (sender.context === "SANDBOX" && dangerousSinks.length > 0) {
    return {
      risk: "HIGH",
      reason: `Sandboxed page communicates with handler invoking ${dangerousSinks.join(", ")}.`,
    };
  }

  if (dangerousSinks.length > 0) {
    return {
      risk: "MEDIUM",
      reason: `Cross-context flow terminates near sinks (${dangerousSinks.join(", ")}).`,
    };
  }

  return {
    risk: "INFO",
    reason: `Cross-context handoff (${sender.context} -> ${receiver.context}).`,
  };
}

/**
 * Returns true if candidate edge `a` is strictly higher-priority than `b`
 * when selecting the single representative edge for a deduplicated group.
 */
function isBetterRepresentative(a, b) {
  const riskDiff = RISK_ORDER[a.risk] - RISK_ORDER[b.risk];
  if (riskDiff !== 0) return riskDiff < 0;

  const sinkDiff = getDangerousSinks(b.receiver).length - getDangerousSinks(a.receiver).length;
  if (sinkDiff !== 0) return sinkDiff < 0;

  const senderLineDiff = (a.sender.line ?? 0) - (b.sender.line ?? 0);
  if (senderLineDiff !== 0) return senderLineDiff < 0;

  return (a.receiver.line ?? 0) - (b.receiver.line ?? 0) < 0;
}

function isBetterChainRepresentative(a, b) {
  const riskDiff = RISK_ORDER[a.risk] - RISK_ORDER[b.risk];
  if (riskDiff !== 0) return riskDiff < 0;

  const sinkDiff = (b.targetSinks?.length ?? 0) - (a.targetSinks?.length ?? 0);
  if (sinkDiff !== 0) return sinkDiff < 0;

  const lineDiff = (a.hop1.sender.line ?? 0) - (b.hop1.sender.line ?? 0);
  if (lineDiff !== 0) return lineDiff < 0;

  return (a.hop2.sender.line ?? 0) - (b.hop2.sender.line ?? 0) < 0;
}

function getWildcardReceiverRank(context) {
  return WILDCARD_RECEIVER_CONTEXT_PRIORITY[context] ?? WILDCARD_RECEIVER_CONTEXT_PRIORITY.UNKNOWN;
}

function isEscalatingTwoHopRoute(hop1, hop2) {
  const originCtx = hop1.sender.context;
  const relayInCtx = hop1.receiver.context;
  const relayOutCtx = hop2.sender.context;
  const targetCtx = hop2.receiver.context;

  if (targetCtx !== "SW" || relayInCtx !== relayOutCtx) {
    return false;
  }

  // CS_MAIN / WAR -> CS_ISOLATED -> SW
  if (CHAIN_UNTRUSTED_ORIGINS.has(originCtx) && relayInCtx === "CS_ISOLATED") {
    return true;
  }

  // SANDBOX -> UI / CS_ISOLATED -> SW
  if (originCtx === "SANDBOX" && SANDBOX_RELAY_CONTEXTS.has(relayInCtx)) {
    return true;
  }

  return false;
}

function scoreMultiHopChain(hop1, hop2) {
  const originCtx = hop1.sender.context;
  const relayCtx = hop1.receiver.context;
  const targetCtx = hop2.receiver.context;
  const route = `${originCtx} -> ${relayCtx} -> ${targetCtx}`;

  const highRiskSinks = getDangerousSinks(hop2.receiver);
  const allTargetSinks = getChainTargetSinks(hop2.receiver);

  if (CHAIN_UNTRUSTED_ORIGINS.has(originCtx) && allTargetSinks.length > 0) {
    return {
      risk: "CRITICAL",
      route,
      targetSinks: allTargetSinks,
      reason: `Untrusted ${originCtx} relays via ${relayCtx} into SW sinks (${allTargetSinks.join(", ")}).`,
    };
  }

  if (originCtx === "SANDBOX" && highRiskSinks.length > 0) {
    return {
      risk: "CRITICAL",
      route,
      targetSinks: highRiskSinks,
      reason: `Sandboxed page relays via ${relayCtx} into privileged SW sinks (${highRiskSinks.join(", ")}).`,
    };
  }

  return {
    risk: "HIGH",
    route,
    targetSinks: allTargetSinks,
    reason: `Escalating 2-hop trust-boundary chain (${route}) reaches privileged SW.`,
  };
}

/**
 * Stitches escalating 2-hop trust-boundary chains (CS_MAIN/WAR -> CS_ISOLATED -> SW and
 * SANDBOX -> UI/CS_ISOLATED -> SW) from pre-dedupe raw edges using strict handler
 * line-range containment on the relay file to prevent false-positive chaining.
 */
export function stitchMultiHopFlows(rawEdges, endpoints = []) {
  if (!Array.isArray(rawEdges) || rawEdges.length === 0) {
    return [];
  }

  // Count distinct sender endpoints per (file, channel) for null-range storage-receiver fallback
  const senderIdsByFileChannel = new Map();
  if (Array.isArray(endpoints) && endpoints.length > 0) {
    for (let i = 0; i < endpoints.length; i++) {
      const ep = endpoints[i];
      if (!ep || ep.role !== "sender") continue;
      const key = `${ep.file}|${ep.channel}`;
      if (!senderIdsByFileChannel.has(key)) senderIdsByFileChannel.set(key, new Set());
      senderIdsByFileChannel.get(key).add(ep.id);
    }
  } else {
    for (let i = 0; i < rawEdges.length; i++) {
      const s = rawEdges[i]?.sender;
      if (!s) continue;
      const key = `${s.file}|${s.channel}`;
      if (!senderIdsByFileChannel.has(key)) senderIdsByFileChannel.set(key, new Set());
      senderIdsByFileChannel.get(key).add(s.id);
    }
  }

  // Index candidate hop2 edges (entering SW) by relay sender file for O(N) lookup
  const hop2BySenderFile = new Map();
  for (let i = 0; i < rawEdges.length; i++) {
    const edge = rawEdges[i];
    if (!edge || edge.receiver?.context !== "SW") continue;
    const senderCtx = edge.sender?.context;
    if (senderCtx !== "CS_ISOLATED" && senderCtx !== "UI") continue;

    const relayFile = edge.sender.file;
    if (!hop2BySenderFile.has(relayFile)) hop2BySenderFile.set(relayFile, []);
    hop2BySenderFile.get(relayFile).push(edge);
  }

  if (hop2BySenderFile.size === 0) {
    return [];
  }

  const dedupedChains = new Map();

  for (let i = 0; i < rawEdges.length; i++) {
    const hop1 = rawEdges[i];
    if (!hop1) continue;

    const originCtx = hop1.sender?.context;
    if (!CHAIN_UNTRUSTED_ORIGINS.has(originCtx) && originCtx !== "SANDBOX") continue;

    const relayFile = hop1.receiver?.file;
    const candidateHop2s = hop2BySenderFile.get(relayFile);
    if (!candidateHop2s || candidateHop2s.length === 0) continue;

    const startLine = hop1.receiver.handlerStartLine;
    const endLine = hop1.receiver.handlerEndLine;
    const hasHandlerRange = startLine != null && endLine != null;

    for (let j = 0; j < candidateHop2s.length; j++) {
      const hop2 = candidateHop2s[j];
      if (!isEscalatingTwoHopRoute(hop1, hop2)) continue;
      if (hop1.sender.file === hop2.receiver.file) continue;
      if (hop1.receiver.file !== hop2.sender.file) continue;

      // Strict containment guard: hop2 sender must sit inside hop1 receiver's handler range,
      // or (only when handlerStartLine is null) relay file has <= 2 senders on hop2.channel.
      let contained = false;
      if (hasHandlerRange) {
        const sendLine = hop2.sender.line;
        contained = sendLine != null && sendLine >= startLine && sendLine <= endLine;
      } else if (startLine == null) {
        const count =
          senderIdsByFileChannel.get(`${hop2.sender.file}|${hop2.channel}`)?.size ?? 0;
        contained = count > 0 && count <= 2;
      }

      if (!contained) continue;

      const { risk, route, targetSinks, reason } = scoreMultiHopChain(hop1, hop2);
      const chain = {
        id: "",
        risk,
        route,
        reason,
        hop1: {
          channel: hop1.channel,
          key: hop1.key,
          sender: hop1.sender,
          receiver: hop1.receiver,
        },
        hop2: {
          channel: hop2.channel,
          key: hop2.key,
          sender: hop2.sender,
          receiver: hop2.receiver,
        },
        targetSinks,
      };

      const dedupeKey = [
        hop1.sender.file,
        hop1.receiver.file,
        hop2.receiver.file,
        hop1.channel,
        hop2.channel,
        hop1.key,
        hop2.key,
      ].join("|");

      const existing = dedupedChains.get(dedupeKey);
      if (!existing || isBetterChainRepresentative(chain, existing)) {
        dedupedChains.set(dedupeKey, chain);
      }
    }
  }

  const chains = [...dedupedChains.values()];
  chains.sort((a, b) => {
    const riskDiff = RISK_ORDER[a.risk] - RISK_ORDER[b.risk];
    if (riskDiff !== 0) return riskDiff;
    const sinkDiff = (b.targetSinks?.length ?? 0) - (a.targetSinks?.length ?? 0);
    if (sinkDiff !== 0) return sinkDiff;
    const routeDiff = a.route.localeCompare(b.route);
    if (routeDiff !== 0) return routeDiff;
    const originDiff = a.hop1.sender.file.localeCompare(b.hop1.sender.file);
    if (originDiff !== 0) return originDiff;
    const relayDiff = a.hop1.receiver.file.localeCompare(b.hop1.receiver.file);
    if (relayDiff !== 0) return relayDiff;
    const targetDiff = a.hop2.receiver.file.localeCompare(b.hop2.receiver.file);
    if (targetDiff !== 0) return targetDiff;
    return (a.hop1.sender.line ?? 0) - (b.hop1.sender.line ?? 0);
  });

  const capped = chains.slice(0, MAX_MULTI_HOP_CHAINS);
  for (let i = 0; i < capped.length; i++) {
    capped[i].id = `chain-${i + 1}`;
  }

  return capped;
}

/**
 * Links 1-hop cross-context sender -> receiver endpoints across all 5 extension channels,
 * stitches escalating 2-hop trust-boundary chains BEFORE dedupe/wildcard capping,
 * suppresses intra-context / same-file storage noise, deduplicates repetitive INFO and
 * multi-site storage edges by (channel, key, sender.file, receiver.file) with `occurrences`,
 * globally caps wildcard INFO flows at 60 (prioritizing SW -> CS_ISOLATED/UI -> UNKNOWN),
 * and returns `{ flows, flowChains, omittedWildcardFlows }`.
 */
export function linkCrossContextFlowsWithStats(endpoints) {
  const senders = endpoints.filter((e) => e.role === "sender");
  const receivers = endpoints.filter((e) => e.role === "receiver");

  const rawEdges = [];
  const seen = new Set();
  const wildcardCountByReceiver = new Map();

  for (const s of senders) {
    for (const r of receivers) {
      if (s.channel !== r.channel) continue;
      if (s.file === r.file && s.line === r.line) continue;

      // Always suppress same-context (e.g. SW -> SW, UI -> UI) or same-file storage links
      if (s.channel === "storage" && (s.context === r.context || s.file === r.file)) {
        continue;
      }

      const matchedKeys = s.keys.filter(
        (sk) => sk !== "*" && (r.keys.includes(sk) || r.keys.includes("*"))
      );

      let keysToEmit = matchedKeys;

      // Wildcard fallback: only across distinct contexts, skip noisy storage wildcards, and cap per receiver
      if (
        keysToEmit.length === 0 &&
        s.channel !== "storage" &&
        s.context !== r.context &&
        s.keys.includes("*") &&
        r.keys.includes("*")
      ) {
        const currentCount = wildcardCountByReceiver.get(r.id) ?? 0;
        if (currentCount < MAX_WILDCARD_EDGES_PER_RECEIVER) {
          wildcardCountByReceiver.set(r.id, currentCount + 1);
          keysToEmit = ["*"];
        }
      }

      for (const key of keysToEmit) {
        const dedupeKey = `${s.channel}|${key}|${s.id}|${r.id}`;
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);

        const { risk, reason } = scoreFlow(s, r);
        rawEdges.push({
          id: "",
          channel: s.channel,
          key,
          risk,
          reason,
          sender: s,
          receiver: r,
          occurrences: 1,
        });
      }
    }
  }

  // Stitch escalating 2-hop chains BEFORE deduplication and global wildcard INFO capping
  const flowChains = stitchMultiHopFlows(rawEdges, endpoints);

  // Deduplicate multi-site storage edges (all risks) and repetitive INFO edges (all channels)
  // by (channel, key, sender.file, receiver.file), keeping the highest-risk representative.
  const dedupedEdges = [];
  const storageGroups = new Map();
  const infoGroups = new Map();

  for (let i = 0; i < rawEdges.length; i++) {
    const edge = rawEdges[i];

    if (edge.channel === "storage") {
      const groupKey = `${edge.channel}|${edge.key}|${edge.sender.file}|${edge.receiver.file}`;
      const existing = storageGroups.get(groupKey);
      if (!existing) {
        storageGroups.set(groupKey, edge);
      } else {
        const totalOccurrences = existing.occurrences + 1;
        if (isBetterRepresentative(edge, existing)) {
          edge.occurrences = totalOccurrences;
          storageGroups.set(groupKey, edge);
        } else {
          existing.occurrences = totalOccurrences;
        }
      }
      continue;
    }

    if (edge.risk === "INFO") {
      const groupKey = `${edge.channel}|${edge.key}|${edge.sender.file}|${edge.receiver.file}`;
      const existing = infoGroups.get(groupKey);
      if (!existing) {
        infoGroups.set(groupKey, edge);
      } else {
        const totalOccurrences = existing.occurrences + 1;
        if (isBetterRepresentative(edge, existing)) {
          edge.occurrences = totalOccurrences;
          infoGroups.set(groupKey, edge);
        } else {
          existing.occurrences = totalOccurrences;
        }
      }
      continue;
    }

    dedupedEdges.push(edge);
  }

  for (const groupedEdge of storageGroups.values()) {
    dedupedEdges.push(groupedEdge);
  }
  for (const groupedEdge of infoGroups.values()) {
    dedupedEdges.push(groupedEdge);
  }

  // Globally cap wildcard INFO edges at 60 while keeping CRITICAL, HIGH, MEDIUM, and keyed INFO uncapped
  const uncappedEdges = [];
  const wildcardInfoEdges = [];

  for (let i = 0; i < dedupedEdges.length; i++) {
    const edge = dedupedEdges[i];
    if (edge.risk === "INFO" && edge.key === "*") {
      wildcardInfoEdges.push(edge);
    } else {
      uncappedEdges.push(edge);
    }
  }

  let keptWildcardInfo = wildcardInfoEdges;
  let omittedWildcardFlows = 0;

  if (wildcardInfoEdges.length > MAX_GLOBAL_WILDCARD_INFO_FLOWS) {
    wildcardInfoEdges.sort((a, b) => {
      const ctxDiff =
        getWildcardReceiverRank(a.receiver.context) -
        getWildcardReceiverRank(b.receiver.context);
      if (ctxDiff !== 0) return ctxDiff;
      const occDiff = (b.occurrences ?? 1) - (a.occurrences ?? 1);
      if (occDiff !== 0) return occDiff;
      const senderFileDiff = a.sender.file.localeCompare(b.sender.file);
      if (senderFileDiff !== 0) return senderFileDiff;
      const receiverFileDiff = a.receiver.file.localeCompare(b.receiver.file);
      if (receiverFileDiff !== 0) return receiverFileDiff;
      return (a.sender.line ?? 0) - (b.sender.line ?? 0);
    });

    keptWildcardInfo = wildcardInfoEdges.slice(0, MAX_GLOBAL_WILDCARD_INFO_FLOWS);
    omittedWildcardFlows = wildcardInfoEdges.length - keptWildcardInfo.length;
  }

  const flows = [...uncappedEdges, ...keptWildcardInfo];

  flows.sort((a, b) => {
    const riskDiff = RISK_ORDER[a.risk] - RISK_ORDER[b.risk];
    if (riskDiff !== 0) return riskDiff;
    const keyDiff = a.key.localeCompare(b.key);
    if (keyDiff !== 0) return keyDiff;
    const senderFileDiff = a.sender.file.localeCompare(b.sender.file);
    if (senderFileDiff !== 0) return senderFileDiff;
    const receiverFileDiff = a.receiver.file.localeCompare(b.receiver.file);
    if (receiverFileDiff !== 0) return receiverFileDiff;
    return (a.sender.line ?? 0) - (b.sender.line ?? 0);
  });

  for (let i = 0; i < flows.length; i++) {
    flows[i].id = `flow-${i + 1}`;
  }

  return {
    flows,
    flowChains,
    omittedWildcardFlows,
  };
}

/**
 * Backwards-compatible wrapper returning the ranked cross-context flows array.
 */
export function linkCrossContextFlows(endpoints) {
  return linkCrossContextFlowsWithStats(endpoints).flows;
}