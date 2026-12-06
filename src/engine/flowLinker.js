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

function getDangerousSinks(receiver) {
  return (receiver.nearbySinks ?? []).filter((sink) =>
    HIGH_RISK_SINKS.some((h) => sink === h || sink.startsWith(`${h}.`))
  );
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

function getWildcardReceiverRank(context) {
  return WILDCARD_RECEIVER_CONTEXT_PRIORITY[context] ?? WILDCARD_RECEIVER_CONTEXT_PRIORITY.UNKNOWN;
}

/**
 * Links 1-hop cross-context sender -> receiver endpoints across all 5 extension channels,
 * suppresses intra-context / same-file storage noise, deduplicates repetitive INFO and
 * multi-site storage edges by (channel, key, sender.file, receiver.file) with `occurrences`,
 * globally caps wildcard INFO flows at 60 (prioritizing SW -> CS_ISOLATED/UI -> UNKNOWN),
 * and returns `{ flows, omittedWildcardFlows }`.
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
    omittedWildcardFlows,
  };
}

/**
 * Backwards-compatible wrapper returning the ranked cross-context flows array.
 */
export function linkCrossContextFlows(endpoints) {
  return linkCrossContextFlowsWithStats(endpoints).flows;
}